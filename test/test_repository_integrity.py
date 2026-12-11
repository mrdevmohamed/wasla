"""Fast, dependency-free checks for the repository's build contract."""

from __future__ import annotations

import re
import shlex
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class RepositoryIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")

    def test_cmake_project_sources_exist(self) -> None:
        match = re.search(
            r"(?ms)^set\(\s*PROJECT_SOURCES\b(.*?)^\)",
            self.cmake,
        )
        self.assertIsNotNone(match, "CMakeLists.txt must define PROJECT_SOURCES")

        missing: list[str] = []
        for raw_line in match.group(1).splitlines():
            source_line = raw_line.split("#", 1)[0].strip()
            for source in shlex.split(source_line):
                if "$" in source:
                    # Platform-dependent CMake lists are validated by the real build.
                    continue
                if not (ROOT / source).is_file():
                    missing.append(source)

        self.assertEqual(
            missing,
            [],
            "CMakeLists.txt references source files that are missing",
        )

    def test_cmake_includes_exist(self) -> None:
        includes = re.findall(
            r"(?m)^\s*include\(\s*[\"']?([^)'\"\s]+)",
            self.cmake,
        )
        missing = [path for path in includes if not (ROOT / path).is_file()]
        self.assertEqual(missing, [], "CMake include files must exist")

    def test_qhotkey_submodule_is_declared(self) -> None:
        gitmodules = (ROOT / ".gitmodules").read_text(encoding="utf-8")
        self.assertIn("path = 3rdparty/QHotkey", gitmodules)
        self.assertRegex(
            self.cmake,
            r"add_subdirectory\(\s*3rdparty/QHotkey\s*\)",
        )

    def test_core_dependency_revisions_are_full_commit_ids(self) -> None:
        pin_file = ROOT / "libs" / "get_source_env.sh"
        content = pin_file.read_text(encoding="utf-8")
        pins = dict(
            re.findall(
                r'(?m)^export\s+(COMMIT_[A-Z0-9_]+)="([0-9a-fA-F]+)"\s*$',
                content,
            )
        )

        # The core migrated to upstream SagerNet sing-box v1.14.7; the
        # MatsuriDayo fork pins (sing-quic, libneko) are gone.
        required = {"COMMIT_SING_BOX"}
        self.assertTrue(required.issubset(pins), "All core source revisions must be pinned")
        self.assertNotIn("COMMIT_SING_QUIC", pins, "MatsuriDayo sing-quic pin is gone")
        self.assertNotIn("COMMIT_LIBNEKO", pins, "libneko pin is gone")
        for name in sorted(required):
            self.assertRegex(
                pins[name],
                r"^[0-9a-fA-F]{40}$",
                f"{name} must be a full 40-character Git commit ID",
            )

        source_script = (ROOT / "libs" / "get_source.sh").read_text(encoding="utf-8")
        for name in required:
            self.assertIn(name, source_script)

    def test_release_version_is_not_empty(self) -> None:
        version = (ROOT / "wasla_version.txt").read_text(encoding="utf-8").strip()
        self.assertTrue(version, "wasla_version.txt must contain a version")

    def test_ci_covers_linux_and_windows(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("ubuntu-24.04", workflow)
        self.assertIn("windows-2022", workflow)
        self.assertIn("cmake --build build", workflow)

    def test_release_workflow_uses_supported_actions_and_runners(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "build-wasla-cmake.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("actions/checkout@v7", workflow)
        self.assertIn("actions/cache@v6", workflow)
        self.assertIn("actions/setup-go@v7", workflow)
        self.assertIn("actions/upload-artifact@v7", workflow)
        self.assertIn("actions/download-artifact@v8", workflow)
        self.assertIn("ubuntu-24.04", workflow)
        self.assertNotIn("ubuntu-latest", workflow)
        self.assertNotIn("ubuntu-20.04", workflow)
        self.assertNotIn("actions/upload-artifact@v3", workflow)
        self.assertNotIn("actions/download-artifact@v3", workflow)

    def test_release_step_generates_release_notes(self) -> None:
        # Releases used to ship with an empty body (v2.0.0-v2.0.3): ghr
        # only sets a body with -b, which was never passed. The Release
        # step must generate notes from the tag and pass them to ghr.
        workflow = (ROOT / ".github" / "workflows" / "build-wasla-cmake.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("releases/generate-notes", workflow)
        self.assertIn('-b "$NOTES"', workflow)
        self.assertIn("./ghr -delete", workflow)

    def test_qt6_only(self) -> None:
        # Qt 5 is no longer supported anywhere in the build.
        self.assertRegex(self.cmake, r"set\(\s*QT_VERSION_MAJOR\s+6\s*\)")
        self.assertNotIn("Qt5::", self.cmake)
        self.assertNotIn("qt5_create_translation", self.cmake)
        self.assertNotIn("WASLA_CROSS", self.cmake)
        self.assertFalse((ROOT / "libs" / "download_qtsdk_win.sh").exists())
        self.assertFalse((ROOT / "libs" / "env_qtsdk.sh").exists())
        self.assertFalse((ROOT / "test" / "test-qt512-sdk-build.sh").exists())
        self.assertFalse((ROOT / "3rdparty" / "base64.h").exists())

        workflow = (ROOT / ".github" / "workflows" / "build-wasla-cmake.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn('"5.12"', workflow)
        self.assertNotIn("debian10-qt5", workflow)
        self.assertNotIn("nekoray_qt_runtime", workflow)
        self.assertNotIn("download_qtsdk_win.sh", workflow)
        self.assertNotIn("env_qtsdk.sh", workflow)
        self.assertIn("install-qt-action", workflow)
        for version in re.findall(r'qt_version:\s*"([^"]+)"', workflow):
            self.assertTrue(
                version.startswith("6."),
                f"release Qt version must be 6.x, got {version}",
            )

    def test_list_connections_implemented(self) -> None:
        # The Connection tab is fed by the core's ListConnections RPC: it
        # must be backed by the sing-box traffic manager, not the old
        # `TODO upstream api` stub that always returned an empty list.
        grpc_box = (ROOT / "go" / "cmd" / "wasla_core" / "grpc_box.go").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("TODO upstream api", grpc_box)
        self.assertIn("instanceTraffic", grpc_box)
        self.assertIn("trafficcontrol", grpc_box)
        self.assertIn("Connections()", grpc_box)
        self.assertIn("ClosedConnections()", grpc_box)
        self.assertIn("NekorayConnectionsJson", grpc_box)
        core = (ROOT / "go" / "cmd" / "wasla_core" / "core.go").read_text(
            encoding="utf-8"
        )
        self.assertIn("AppendTracker(trafficManager)", core)

    def test_connection_statistics_enabled(self) -> None:
        # The Connection tab only polls when connection_statistics is on,
        # so it must default to on and the settings checkbox must not be
        # disabled.
        datastore = (ROOT / "main" / "WaslaGui_DataStore.hpp").read_text(
            encoding="utf-8"
        )
        self.assertIn("bool connection_statistics = true;", datastore)
        settings = (ROOT / "ui" / "dialog_basic_settings.cpp").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("connection_statistics_box->setDisabled(true)", settings)

        deploy_linux = (ROOT / "libs" / "deploy_linux64.sh").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("nekoray_qt_runtime", deploy_linux)
        self.assertIn("libQt6Core", deploy_linux)

    def test_core_log_config_uses_wall_clock_without_disable_color(self) -> None:
        # sing-box 1.14 ignores `disable_color` in JSON (DisableColor is
        # tagged json:"-" in option/options.go), so the generated config
        # must not claim it. Wall-clock timestamps come from `timestamp`.
        config_builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("disable_color", config_builder)
        log_lines = [
            line
            for line in config_builder.splitlines()
            if 'coreConfig["log"]' in line
        ]
        self.assertEqual(len(log_lines), 1, "log config must be set in one place")
        self.assertIn('"timestamp", true', log_lines[0])
    def test_dns_predefined_rule_must_not_blank_a_aaaa(self) -> None:
        # Regression test (fix/dns-predefined-aaaa-rule): a predefined
        # DNS rule matching A/AAAA answers every fresh lookup with an
        # empty NOERROR (first match wins, no fallthrough), so no new
        # domain ever resolves. The built-in blanking rule may only
        # cover NIMLOC/SRV (query types 32/33, as before commit 2cceb37).
        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(encoding="utf-8")
        vpn_template = (ROOT / "res" / "vpn" / "sing-box-vpn.json").read_text(
            encoding="utf-8"
        )
        for name, text in (("ConfigBuilder.cpp", builder), ("sing-box-vpn.json", vpn_template)):
            self.assertNotIn(
                '"AAAA"',
                text,
                f"{name} must not contain a predefined rule matching A/AAAA",
            )
        self.assertIn("QJsonArray{32, 33}", builder)
        self.assertIn("[32, 33]", vpn_template)

    def test_connection_statistics_migration_for_pre_201_configs(self) -> None:
        # Regression test (fix/connection-statistics-migration): PR #11
        # changed the default to true, but every pre-2.0.1 config has
        # "conn_stat": false saved — the old checkbox was disabled, so
        # a saved false was never a user choice. Loading such a config
        # must flip it on exactly once; a later explicit off must stay
        # off, which is what the migration marker is for.
        datastore_hpp = (ROOT / "main" / "WaslaGui_DataStore.hpp").read_text(
            encoding="utf-8"
        )
        self.assertIn("bool connection_statistics_migrated = false;", datastore_hpp)
        waslagui = (ROOT / "main" / "WaslaGui.cpp").read_text(encoding="utf-8")
        self.assertIn(
            '"conn_stat_migrated", &connection_statistics_migrated', waslagui
        )
        migration = re.search(
            r"(?ms)if \(!connection_statistics_migrated\)\s*\{"
            r"[^}]*connection_statistics = true;"
            r"[^}]*connection_statistics_migrated = true;"
            r"[^}]*Save\(\);",
            waslagui,
        )
        self.assertIsNotNone(
            migration,
            "loading an unmigrated config must flip connection_statistics on, "
            "set the marker, and persist it",
        )

    def test_ssh_bean_registered(self) -> None:
        # Phase 1 (Direct SSH): the SSH bean must be reachable from every
        # wiring point, or the type silently becomes an invalid bean.
        database = (ROOT / "db" / "Database.cpp").read_text(encoding="utf-8")
        self.assertIn('type == "ssh"', database)
        self.assertIn("new WaslaGui_fmt::SSHBean()", database)

        proxy_entity = (ROOT / "db" / "ProxyEntity.hpp").read_text(encoding="utf-8")
        self.assertIn("class SSHBean;", proxy_entity)
        self.assertIn("SSHBean() const", proxy_entity)

        includes = (ROOT / "fmt" / "includes.h").read_text(encoding="utf-8")
        self.assertIn('#include "SSHBean.hpp"', includes)

        dialog = (ROOT / "ui" / "edit" / "dialog_edit_profile.cpp").read_text(
            encoding="utf-8"
        )
        self.assertIn('LOAD_TYPE("ssh")', dialog)
        self.assertIn("new EditSSH(this)", dialog)

        updater = (ROOT / "sub" / "GroupUpdater.cpp").read_text(encoding="utf-8")
        self.assertIn('str.startsWith("ssh://")', updater)
        self.assertIn('NewProxyEntity("ssh")', updater)

        for name in ("edit_ssh.h", "edit_ssh.cpp", "edit_ssh.ui"):
            self.assertIn(name, self.cmake)
            self.assertTrue((ROOT / "ui" / "edit" / name).is_file())

    def test_ssh_outbound_json_shape(self) -> None:
        # The bean must emit exactly the stock sing-box ssh outbound
        # (option/ssh.go): only non-empty fields, private_key / host_key
        # as one-element lists. The sample below is the password-auth
        # shape BuildCoreObjSingBox emits; `wasla_core check` validates
        # it against the real sing-box parser (see verification notes).
        import json

        sample = json.loads(
            (ROOT / "test" / "ssh-outbound-sample.json").read_text(
                encoding="utf-8"
            )
        )
        ssh = next(
            o for o in sample["outbounds"] if o["type"] == "ssh"
        )
        self.assertEqual(ssh["server"], "127.0.0.1")
        self.assertEqual(ssh["server_port"], 2222)
        self.assertEqual(ssh["user"], "testuser")
        self.assertEqual(ssh["password"], "testpass")
        self.assertEqual(
            set(ssh),
            {"type", "server", "server_port", "user", "password", "tag"},
            "sample must contain only stock ssh outbound keys",
        )

        box = (ROOT / "fmt" / "Bean2CoreObj_box.cpp").read_text(encoding="utf-8")
        ssh_emit = re.search(
            r"(?ms)SSHBean::BuildCoreObjSingBox\(\)(.*?)\n    \}\n\}",
            box,
        )
        self.assertIsNotNone(ssh_emit, "SSHBean::BuildCoreObjSingBox must exist")
        emit = ssh_emit.group(1)
        self.assertIn('"type", "ssh"', emit)
        for field in (
            "password",
            "private_key",
            "private_key_path",
            "private_key_passphrase",
            "host_key",
            "client_version",
        ):
            self.assertIn(f'"{field}"', emit, f"emission must handle {field}")
        # List-valued stock options are emitted as one-element arrays.
        self.assertIn('QJsonArray{private_key}', emit)
        self.assertIn('QJsonArray{host_key}', emit)

    def test_ssh_link_round_trip_shape(self) -> None:
        # ssh://[user[:password]@]host[:port][?params]#name, port 22 by
        # default; unknown query params ignored. Private keys are NEVER
        # in links: the export path must not reference them at all.
        link2bean = (ROOT / "fmt" / "Link2Bean.cpp").read_text(encoding="utf-8")
        parse = re.search(
            r"(?ms)SSHBean::TryParseLink\(.*?\n    \}",
            link2bean,
        )
        self.assertIsNotNone(parse, "SSHBean::TryParseLink must exist")
        body = parse.group(0)
        self.assertIn("url.userName()", body)
        self.assertIn("url.password()", body)
        self.assertIn("url.host()", body)
        self.assertIn("serverPort = 22", body)
        self.assertIn("user.isEmpty() || serverAddress.isEmpty()", body)

        bean2link = (ROOT / "fmt" / "Bean2Link.cpp").read_text(encoding="utf-8")
        export = re.search(
            r"(?ms)SSHBean::ToShareLink\(\)(.*?)\n    \}",
            bean2link,
        )
        self.assertIsNotNone(export, "SSHBean::ToShareLink must exist")
        export_body = export.group(1)
        self.assertIn('setScheme("ssh")', export_body)
        self.assertIn("setUserName(user)", export_body)
        self.assertIn("setPassword(password)", export_body)
        for leaked in ("private_key", "private_key_path", "passphrase"):
            self.assertNotIn(
                leaked,
                export_body,
                f"exported ssh:// link must never contain {leaked}",
            )

    def test_ssh_2b_registry_swap(self) -> None:
        # Phase 2b: wasla_core's `ssh` type must be the custom sshx
        # outbound (stock-compatible when no transport is set), not
        # the stock sing-box one. include.OutboundRegistry() registers
        # stock ssh internally, so the swap is a re-registration that
        # overwrites it by type name — it must happen in coreContext(),
        # which both `check` and the run CLI path share.
        core = (ROOT / "go" / "cmd" / "wasla_core" / "core.go").read_text(
            encoding="utf-8"
        )
        self.assertIn("sshx.RegisterOutbound(outboundRegistry)", core)
        self.assertIn("include.OutboundRegistry()", core)
        # The swap must come from the sshx package, not from a second
        # stock registration in wasla_core itself.
        self.assertNotIn("ssh.RegisterOutbound", core)

        sshx = ROOT / "go" / "cmd" / "wasla_core" / "sshx"
        for name in ("sshx.go", "options.go", "chain.go", "outbound.go"):
            self.assertTrue((sshx / name).is_file(), f"sshx/{name} must exist")
        register = (sshx / "sshx.go").read_text(encoding="utf-8")
        self.assertIn("outbound.Register[Options](registry, C.TypeSSH, NewOutbound)", register)

    def test_ssh_2b_transport_shape(self) -> None:
        # The transport object (design §2) must carry every documented
        # field; absent transport means stock behavior; an unknown type
        # must be a clear error, never a silent fall-back to direct.
        import json

        sample = json.loads(
            (ROOT / "test" / "ssh-tls-outbound-sample.json").read_text(
                encoding="utf-8"
            )
        )
        ssh = next(o for o in sample["outbounds"] if o["type"] == "ssh")
        transport = ssh["transport"]
        self.assertEqual(transport["type"], "tls")
        self.assertEqual(transport["sni"], "localhost")
        self.assertTrue(transport["insecure"])
        self.assertEqual(transport["alpn"], ["h2", "http/1.1"])
        self.assertEqual(transport["utls_fingerprint"], "chrome")

        options = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "options.go").read_text(
            encoding="utf-8"
        )
        for field in (
            'json:"type,omitempty"',
            'json:"proxy_server,omitempty"',
            'json:"proxy_port,omitempty"',
            'json:"sni,omitempty"',
            'json:"alpn,omitempty"',
            'json:"insecure,omitempty"',
            'json:"utls_fingerprint,omitempty"',
            'json:"payload,omitempty"',
            'json:"ws_path,omitempty"',
            'json:"ws_host,omitempty"',
            'json:"ws_headers,omitempty"',
        ):
            self.assertIn(field, options, f"transport must declare {field}")
        self.assertIn("unknown ssh transport type", options)
        self.assertIn("not implemented yet", options)
        self.assertIn("ServerName", options)

        chain = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "chain.go").read_text(
            encoding="utf-8"
        )
        self.assertIn("tls.NewDialer(base, tlsConfig)", chain)
        self.assertIn("tls.NewClientWithOptions", chain)
        self.assertIn("resolveSNI", chain)

        outbound = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "outbound.go").read_text(
            encoding="utf-8"
        )
        # The copy must say how it differs from stock sing-box 1.14.7
        # protocol/ssh, or a future upstream sync cannot be diffed.
        self.assertIn("protocol/ssh/outbound.go", outbound)
        self.assertIn("WASLA-2b", outbound)
        self.assertIn("s.transportDialer.DialContext", outbound)

    def test_ssh_2b_gui_transport(self) -> None:
        # The editor offers Direct / SSL (SNI) only in this phase (no
        # payload/WS UI yet); the TLS fields + the honesty note about
        # uTLS must be present; the bean persists the transport fields
        # and emits `transport` only when type != direct.
        # NOTE (Phase 2c): "Custom payload" is now a transport entry
        # too — the 2c test below owns that assertion; this test only
        # pins the 2b TLS half.
        # NOTE (Phase 2d): "WebSocket" / "WebSocket (TLS)" are now
        # transport entries too — the 2d test below owns that
        # assertion; the old assertNotIn("WebSocket") is gone.
        bean = (ROOT / "fmt" / "SSHBean.hpp").read_text(encoding="utf-8")
        for field in (
            "transport_type",
            "transport_sni",
            "transport_insecure",
            "transport_alpn",
            "transport_utls_fingerprint",
        ):
            self.assertIn(field, bean, f"SSHBean must persist {field}")

        ui = (ROOT / "ui" / "edit" / "edit_ssh.ui").read_text(encoding="utf-8")
        self.assertIn("SSL (SNI)", ui)
        self.assertIn("not the fact that SSH runs inside", ui)

        edit = (ROOT / "ui" / "edit" / "edit_ssh.cpp").read_text(encoding="utf-8")
        self.assertIn("Preset::SingBox::UtlsFingerPrint", edit)
        self.assertIn('bean->transport_type = "tls"', edit)

        box = (ROOT / "fmt" / "Bean2CoreObj_box.cpp").read_text(encoding="utf-8")
        emit = re.search(
            r"(?ms)SSHBean::BuildCoreObjSingBox\(\)(.*?)\n    \}\n\}",
            box,
        )
        self.assertIsNotNone(emit, "SSHBean::BuildCoreObjSingBox must exist")
        self.assertIn('transport_type == "tls"', emit.group(1))
        self.assertIn('outbound["transport"] = transport', emit.group(1))

    def test_ssh_2b_link_round_trip(self) -> None:
        # ssh://...?transport=tls&sni=... round-trips; unknown
        # transport values are ignored on import; keys never in links.
        link2bean = (ROOT / "fmt" / "Link2Bean.cpp").read_text(encoding="utf-8")
        parse = re.search(
            r"(?ms)SSHBean::TryParseLink\(.*?\n    \}",
            link2bean,
        )
        self.assertIsNotNone(parse, "SSHBean::TryParseLink must exist")
        body = parse.group(0)
        self.assertIn('"transport"', body)
        self.assertIn('"tls"', body)
        self.assertIn('"sni"', body)

        bean2link = (ROOT / "fmt" / "Bean2Link.cpp").read_text(encoding="utf-8")
        export = re.search(
            r"(?ms)SSHBean::ToShareLink\(\)(.*?)\n    \}",
            bean2link,
        )
        self.assertIsNotNone(export, "SSHBean::ToShareLink must exist")
        export_body = export.group(1)
        self.assertIn('addQueryItem("transport", "tls")', export_body)
        self.assertIn('addQueryItem("sni"', export_body)

    def test_ssh_2a_http_proxy_bean_fields(self) -> None:
        # Phase 2a: the bean persists the proxy fields (server, port
        # default 80, user, password) via _add(configItem(...)) like
        # the transport_* fields, and emits the stock `http` outbound
        # as an extra outbound — never a `transport` object (the http
        # mode is a detour, not a sshx chain link; sshx rejects
        # transport type "http" as not implemented yet).
        bean = (ROOT / "fmt" / "SSHBean.hpp").read_text(encoding="utf-8")
        for field in (
            "transport_proxy_server",
            "transport_proxy_port",
            "transport_proxy_user",
            "transport_proxy_password",
        ):
            self.assertIn(field, bean, f"SSHBean must persist {field}")
        self.assertIn(
            '"transport_proxy_port", &transport_proxy_port, itemType::integer',
            bean,
        )
        self.assertIn("int transport_proxy_port = 80;", bean)

        box = (ROOT / "fmt" / "Bean2CoreObj_box.cpp").read_text(encoding="utf-8")
        emit = re.search(
            r"(?ms)SSHBean::BuildCoreObjSingBox\(\)(.*?)\n    \}\n\}",
            box,
        )
        self.assertIsNotNone(emit, "SSHBean::BuildCoreObjSingBox must exist")
        body = emit.group(1)
        self.assertIn('transport_type == "http"', body)
        self.assertIn('{"type", "http"}', body)
        self.assertIn('"server", proxyServer', body)
        self.assertIn('"server_port", transport_proxy_port', body)
        self.assertIn('"username"', body)
        self.assertIn('"password"', body)
        self.assertIn("extra_outbounds.append(proxy)", body)
        self.assertIn("HTTP proxy server is empty", body)
        self.assertIn("HTTP proxy port is invalid", body)

        abstract = (ROOT / "fmt" / "AbstractBean.hpp").read_text(
            encoding="utf-8"
        )
        self.assertIn("QJsonArray extra_outbounds;", abstract)

    def test_ssh_2a_http_proxy_config_shape(self) -> None:
        # The generated config (test/ssh-http-proxy-outbound-sample.json)
        # must be exactly what ConfigBuilder emits for an ssh-via-http
        # profile: the stock http outbound tagged <tag>-http-proxy, the
        # ssh outbound with detour to it, no `transport` object on the
        # ssh outbound, and the ssh server still the sshd address.
        # `wasla_core check` validates this shape against the real
        # sing-box parser (see verification notes).
        import json

        sample = json.loads(
            (ROOT / "test" / "ssh-http-proxy-outbound-sample.json").read_text(
                encoding="utf-8"
            )
        )
        outbounds = sample["outbounds"]
        proxy = next(o for o in outbounds if o["type"] == "http")
        self.assertEqual(proxy["tag"], "ssh-out-http-proxy")
        self.assertEqual(proxy["server"], "127.0.0.1")
        self.assertEqual(proxy["server_port"], 18081)
        self.assertEqual(proxy["username"], "proxyuser")
        self.assertEqual(proxy["password"], "proxypass")
        self.assertEqual(
            set(proxy),
            {"type", "server", "server_port", "username", "password", "tag"},
            "sample http outbound must contain only stock http keys",
        )
        ssh = next(o for o in outbounds if o["type"] == "ssh")
        self.assertEqual(ssh["detour"], "ssh-out-http-proxy")
        self.assertEqual(ssh["server"], "127.0.0.1")
        self.assertEqual(ssh["server_port"], 2222)
        self.assertNotIn("transport", ssh)

        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(
            encoding="utf-8"
        )
        self.assertIn("extraOutbounds = coreR.extra_outbounds", builder)
        self.assertIn('tagOut + "-http-proxy"', builder)
        self.assertIn('outbound["detour"] = extraTag', builder)
        self.assertIn("extraOutbounds.size()", builder)
        # The proxy host is a front endpoint: it must be resolved
        # directly, like the profile's own server address.
        self.assertIn('extra["server"].toString()', builder)
        self.assertIn('status->domainListDNSDirect += "full:" + extraServer', builder)

    def test_ssh_2a_gui_http_proxy(self) -> None:
        # The editor offers HTTP proxy as transport index 2 (0 Direct,
        # 1 SSL (SNI)) with a proxy field group shown only for it, and
        # clears the proxy fields when the user switches away — same
        # convention as the TLS fields.
        ui = (ROOT / "ui" / "edit" / "edit_ssh.ui").read_text(encoding="utf-8")
        self.assertIn("HTTP proxy", ui)
        for widget in (
            "proxy_server",
            "proxy_port",
            "proxy_user",
            "proxy_password",
            "http_note",
        ):
            self.assertIn(f'name="{widget}"', ui, f"edit_ssh.ui must have {widget}")
        self.assertIn("never put in share links", ui)

        edit = (ROOT / "ui" / "edit" / "edit_ssh.cpp").read_text(encoding="utf-8")
        self.assertIn('bean->transport_type = "http"', edit)
        self.assertIn("currentIndex() == 2", edit)
        self.assertIn("transport_proxy_server", edit)
        self.assertIn("transport_proxy_port", edit)
        self.assertIn("transport_proxy_user", edit)
        self.assertIn("transport_proxy_password", edit)

    def test_ssh_2a_link_round_trip(self) -> None:
        # ssh://...?transport=http&proxy=host:port[&proxy_user=...]
        # round-trips; the proxy password is NEVER in links (same rule
        # as private keys); a proxy without a port defaults to 80.
        link2bean = (ROOT / "fmt" / "Link2Bean.cpp").read_text(encoding="utf-8")
        parse = re.search(
            r"(?ms)SSHBean::TryParseLink\(.*?\n    \}",
            link2bean,
        )
        self.assertIsNotNone(parse, "SSHBean::TryParseLink must exist")
        body = parse.group(0)
        self.assertIn('"http"', body)
        self.assertIn('"proxy"', body)
        self.assertIn('"proxy_user"', body)
        self.assertIn("transport_proxy_server", body)
        self.assertIn("transport_proxy_port", body)
        self.assertNotIn("transport_proxy_password", body)

        bean2link = (ROOT / "fmt" / "Bean2Link.cpp").read_text(encoding="utf-8")
        export = re.search(
            r"(?ms)SSHBean::ToShareLink\(\)(.*?)\n    \}",
            bean2link,
        )
        self.assertIsNotNone(export, "SSHBean::ToShareLink must exist")
        export_body = export.group(1)
        self.assertIn('addQueryItem("transport", "http")', export_body)
        self.assertIn('addQueryItem("proxy",', export_body)
        self.assertIn('addQueryItem("proxy_user",', export_body)
        self.assertNotIn(
            "transport_proxy_password",
            export_body,
            "exported ssh:// link must never contain the proxy password",
        )

    def test_ssh_2c_payload_template_engine(self) -> None:
        # Phase 2c: the sshx template engine (payload.go) substitutes
        # every documented placeholder against the REAL sshd address
        # and validates the proxy response (200/101 accepted, anything
        # else rejected with the status code named). The provider
        # presets from design §7 must be present VERBATIM — header
        # case differs between templates on purpose and the vpnhck
        # HTTP template uses an absolute-form request line.
        payload = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "payload.go").read_text(
            encoding="utf-8"
        )
        self.assertTrue((ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "payload.go").is_file())
        for placeholder in (
            '"[host_port]"',
            '"[ssh_host]"',
            '"[ssh_port]"',
            '"[host]"',
            '"[port]"',
            '"[ssh]"',
            '"[protocol]"',
            '"[ua]"',
            '"[crlf]"',
            '"[lf]"',
            '"[raw]"',
            '"[real_raw]"',
            '"[netData]"',
            '"[realData]"',
            '"[method]"',
            '"[random]"',
        ):
            self.assertIn(placeholder, payload, f"template engine must handle {placeholder}")
        # The [raw] value is CONNECT host:port HTTP/1.0 + blank line.
        self.assertIn('"CONNECT "+hostPort+" HTTP/1.0\\r\\n\\r\\n"', payload)
        self.assertIn('"HTTP/1.1"', payload)
        self.assertIn("defaultUserAgent", payload)
        # Response validation: 200 and 101 accepted, 407/403 rejected
        # with the status named; the read must stop at \r\n\r\n so it
        # never over-reads the SSH banner that follows.
        self.assertIn("validatePayloadResponse", payload)
        self.assertIn("code == 200 || code == 101", payload)
        self.assertIn("proxy rejected the request with HTTP status", payload)
        self.assertIn('"\\r\\n\\r\\n"', payload)
        # Chain wiring: payload is one chain link, appended in
        # buildChain — the outbound/connect() path is untouched.
        chain = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "chain.go").read_text(
            encoding="utf-8"
        )
        self.assertIn("TransportPayload:", chain)
        self.assertIn("payloadLink(ctx, logger, serverAddr, transport)", chain)
        self.assertIn("tls.NewDialer(base, tlsConfig)", chain)
        # The presets, verbatim, in the engine's own doc comment.
        for preset in (
            "GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]",
            "GET wss://de1.vpnhck.site/ HTTP/1.1[crlf]Host: de1.vpnhck.site[crlf]Upgrade: Websocket[crlf]Connection: Keep-Alive[crlf][crlf]",
            "GET / HTTP/1.1[crlf]Host: de1.vpnhck.site[crlf]Upgrade: websocket[crlf][crlf]",
            "GET / HTTP/1.1[crlf]Host: uk.sshws.net[crlf]Upgrade: websocket[crlf][crlf]",
        ):
            self.assertIn(preset, payload, f"preset must be verbatim in payload.go: {preset[:40]}...")
        # Transport options: ssh_host/ssh_port + check_response
        # (nil/absent = check ON), and payload is now accepted.
        options = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "options.go").read_text(
            encoding="utf-8"
        )
        for field in (
            'json:"ssh_host,omitempty"',
            'json:"ssh_port,omitempty"',
            'json:"check_response,omitempty"',
        ):
            self.assertIn(field, options, f"transport must declare {field}")
        self.assertIn("resolveSSHHost", options)
        self.assertIn("resolveSSHPort", options)
        self.assertIn("responseCheckEnabled", options)
        # NOTE (Phase 2e): tls+payload joined the accepted list —
        # the 2c-era assertion pinned the five-type list; the 2e
        # test below owns the full list.
        self.assertIn("TransportDirect, TransportTLS, TransportPayload, TransportWS, TransportWSS, TransportTLSPayload:", options)
        # The SSH host-verification name is the real sshd host, not
        # the dialled front.
        outbound = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "outbound.go").read_text(
            encoding="utf-8"
        )
        self.assertIn("WASLA-2c", outbound)
        self.assertIn("s.sshHost", outbound)

    def test_ssh_2c_payload_bean_fields_and_emission(self) -> None:
        # Phase 2c: the bean persists the payload fields (template,
        # sshd host/port, response-check toggle defaulting ON) via
        # _add(configItem(...)), and emits a `transport` object with
        # payload + ssh_host/ssh_port — while the outbound's own
        # server/server_port stay the FRONT proxy (the profile
        # Address/Port). The sample config is exactly what the bean
        # emits; `wasla_core check` validates it against the real
        # sing-box parser (see verification notes).
        import json

        bean = (ROOT / "fmt" / "SSHBean.hpp").read_text(encoding="utf-8")
        for field in (
            "transport_payload",
            "transport_ssh_host",
            "transport_ssh_port",
            "transport_check_response",
        ):
            self.assertIn(field, bean, f"SSHBean must persist {field}")
        self.assertIn(
            '"transport_payload", &transport_payload, itemType::string',
            bean,
        )
        self.assertIn(
            '"transport_ssh_port", &transport_ssh_port, itemType::integer',
            bean,
        )
        self.assertIn("int transport_ssh_port = 22;", bean)
        self.assertIn("bool transport_check_response = true;", bean)

        sample = json.loads(
            (ROOT / "test" / "ssh-payload-outbound-sample.json").read_text(
                encoding="utf-8"
            )
        )
        ssh = next(o for o in sample["outbounds"] if o["type"] == "ssh")
        # server/server_port = the FRONT proxy (the CONNECT proxy in
        # the live test); the sshd is inside transport.
        self.assertEqual(ssh["server"], "127.0.0.1")
        self.assertEqual(ssh["server_port"], 18081)
        transport = ssh["transport"]
        self.assertEqual(transport["type"], "payload")
        self.assertEqual(
            transport["payload"],
            "CONNECT [host_port] HTTP/1.1[crlf]Host: [host_port][crlf][crlf]",
        )
        self.assertEqual(transport["ssh_host"], "127.0.0.1")
        self.assertEqual(transport["ssh_port"], 2222)
        self.assertTrue(transport["check_response"])

        box = (ROOT / "fmt" / "Bean2CoreObj_box.cpp").read_text(encoding="utf-8")
        emit = re.search(
            r"(?ms)SSHBean::BuildCoreObjSingBox\(\)(.*?)\n    \}\n\}",
            box,
        )
        self.assertIsNotNone(emit, "SSHBean::BuildCoreObjSingBox must exist")
        body = emit.group(1)
        self.assertIn('transport_type == "payload"', body)
        self.assertIn('{"type", "payload"}', body)
        self.assertIn('"payload", transport_payload', body)
        self.assertIn('"ssh_host"', body)
        self.assertIn('"ssh_port"', body)
        self.assertIn('"check_response"', body)
        self.assertIn("Custom payload is empty", body)

    def test_ssh_2c_config_builder_dns(self) -> None:
        # Phase 2c: ConfigBuilder resolves BOTH domain names directly
        # — the front proxy (serverAddress, as before) and the real
        # sshd host (transport_ssh_host), which the payload names.
        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(
            encoding="utf-8"
        )
        self.assertIn('transport_type == "payload"', builder)
        self.assertIn("transport_ssh_host", builder)
        self.assertIn(
            'status->domainListDNSDirect += "full:" + sshHost', builder
        )

    def test_ssh_2c_gui_payload(self) -> None:
        # Phase 2c: the editor offers Custom payload as transport
        # index 3 (0 Direct, 1 SSL (SNI), 2 HTTP proxy) with a payload
        # text area + preset menu + sshd host/port fields +
        # response-check toggle, and clears the payload fields when
        # the user switches away — same convention as the TLS/HTTP
        # fields.
        # Redesign (2026-12-04): the placeholder legend is gone —
        # autocomplete + live preview replaced it (see
        # test_ssh_editor_redesign) — and the 2a proxy server/port
        # widgets no longer double as a disabled front-endpoint
        # display in payload mode; the front IS the profile
        # Address/Port, shown once at the top of the dialog.
        ui = (ROOT / "ui" / "edit" / "edit_ssh.ui").read_text(encoding="utf-8")
        self.assertIn("Custom payload", ui)
        for widget in (
            "payload_preset",
            "payload",
            "ssh_host",
            "ssh_port",
            "check_response",
            "payload_note",
        ):
            self.assertIn(f'name="{widget}"', ui, f"edit_ssh.ui must have {widget}")
        self.assertNotIn(
            'name="payload_legend"',
            ui,
            "the placeholder legend was replaced by autocomplete + live preview",
        )
        self.assertIn("WS upgrade (Jana's provider)", ui)
        self.assertIn("vpnhck HTTP (port 80)", ui)
        self.assertIn("fastssh WS (ports 80/2086)", ui)
        self.assertIn("CONNECT", ui)

        edit = (ROOT / "ui" / "edit" / "edit_ssh.cpp").read_text(encoding="utf-8")
        self.assertIn('bean->transport_type = "payload"', edit)
        self.assertIn("currentIndex() == 3", edit)
        self.assertIn("transport_payload", edit)
        self.assertIn("transport_ssh_host", edit)
        self.assertIn("transport_ssh_port", edit)
        self.assertIn("transport_check_response", edit)
        # The presets in the editor, verbatim (same strings as the
        # engine test pins in payload.go).
        for preset in (
            "GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]",
            "GET wss://de1.vpnhck.site/ HTTP/1.1[crlf]Host: de1.vpnhck.site[crlf]Upgrade: Websocket[crlf]Connection: Keep-Alive[crlf][crlf]",
            "GET / HTTP/1.1[crlf]Host: de1.vpnhck.site[crlf]Upgrade: websocket[crlf][crlf]",
            "GET / HTTP/1.1[crlf]Host: uk.sshws.net[crlf]Upgrade: websocket[crlf][crlf]",
        ):
            self.assertIn(preset, edit, f"editor preset must be verbatim: {preset[:40]}...")

    def test_ssh_editor_redesign(self) -> None:
        # SSH editor redesign (2026-12-04, Jana-approved mockup):
        # two-column compact layout with collapsible sections, a
        # transport pill switcher instead of the dropdown, only the
        # selected transport's field group shown, the disabled proxy
        # mirror fields removed, and a payload editor with
        # autocomplete + live preview + blank-line warning.
        # The bean/core contract is unchanged: the hidden combo
        # stays the state holder with the same index mapping, and
        # onEnd keeps clearing foreign fields.
        ui = (ROOT / "ui" / "edit" / "edit_ssh.ui").read_text(encoding="utf-8")
        for widget in (
            "ssh_section_toggle",
            "ssh_section",
            "transport_section_toggle",
            "transport_section",
            "pill_direct",
            "pill_http",
            "pill_payload",
            "pill_tls",
            "pill_tls_payload",
            "pill_ws",
            "pill_wss",
            "direct_note",
            "tls_group",
            "http_group",
            "ssh_server_group",
            "payload_group",
            "ws_group",
            "payload_preview",
            "payload_status",
            "payload_hint",
        ):
            self.assertIn(f'name="{widget}"', ui, f"edit_ssh.ui must have {widget}")
        # The transport combo keeps all 7 entries (it is the state
        # holder, hidden at runtime) — and the pill labels are the
        # short forms from the mockup.
        for label in ("Direct", "SSL (SNI)", "HTTP proxy", "Custom payload", "WebSocket (TLS)", "Payload + SSL"):
            self.assertIn(label, ui)

        edit = (ROOT / "ui" / "edit" / "edit_ssh.cpp").read_text(encoding="utf-8")
        self.assertIn("ui->transport->setVisible(false)", edit)
        for pill, index in (
            ("pill_direct", 0),
            ("pill_tls", 1),
            ("pill_http", 2),
            ("pill_payload", 3),
            ("pill_ws", 4),
            ("pill_wss", 5),
            ("pill_tls_payload", 6),
        ):
            self.assertIn(
                f"pillGroup->addButton(ui->{pill}, {index})",
                edit,
                f"{pill} must map to transport index {index}",
            )
        self.assertIn("updatePayloadPreview", edit)
        self.assertIn("PayloadPlaceholders::expand", edit)
        self.assertIn("Ends with a blank line", edit)
        self.assertIn("Does not end with a blank line", edit)
        # The mirror is gone: no code may re-enable or refill the
        # proxy fields outside HTTP mode.
        self.assertNotIn("setEnabled(!isPayload", edit)

        # The autocomplete/highlight table must offer exactly the
        # placeholders the engine supports (same 16 spellings the
        # engine test pins in payload.go) — no invented ones.
        for name in (
            "payload_editor.h",
            "payload_editor.cpp",
        ):
            self.assertTrue((ROOT / "ui" / "edit" / name).is_file(), f"ui/edit/{name} must exist")
        table = (ROOT / "ui" / "edit" / "payload_editor.cpp").read_text(encoding="utf-8")
        for placeholder in (
            '"[host_port]"',
            '"[ssh_host]"',
            '"[ssh_port]"',
            '"[host]"',
            '"[port]"',
            '"[ssh]"',
            '"[protocol]"',
            '"[ua]"',
            '"[crlf]"',
            '"[lf]"',
            '"[raw]"',
            '"[real_raw]"',
            '"[netData]"',
            '"[realData]"',
            '"[method]"',
            '"[random]"',
        ):
            self.assertIn(placeholder, table, f"autocomplete must offer {placeholder}")
        self.assertNotIn("[split]", table, "the engine has no [split] placeholder")
        self.assertNotIn("[instant_split]", table)

        # Layout fix (2026-12-04): the edit dialog must size to its
        # content, shrink when a section collapses or the transport
        # changes, and never be taller than the screen — collapsing
        # a section used to leave a blank area above Common.
        dialog_ui = (ROOT / "ui" / "edit" / "dialog_edit_profile.ui").read_text(encoding="utf-8")
        self.assertIn('class="QScrollArea"', dialog_ui, "the left column must scroll when taller than the screen")
        self.assertIn('name="left_scroll"', dialog_ui)
        self.assertIn('name="widgetResizable"', dialog_ui)
        dialog = (ROOT / "ui" / "edit" / "dialog_edit_profile.cpp").read_text(encoding="utf-8")
        # The old setAlignment call passed the inner layout, which
        # never matches a QWidgetItem — a no-op that left the column
        # centred, so leftover space showed as a blank above Common.
        # No alignment may be set on the scroll area either: an
        # aligned item keeps its sizeHint height instead of
        # stretching to fill the dialog.
        self.assertNotIn("setAlignment(ui->left, Qt::AlignTop)", dialog)
        self.assertNotIn("setAlignment(ui->left_scroll", dialog)
        # An existing profile shows its type as a read-only display,
        # not a blank grid cell.
        self.assertIn("ui->type->setEnabled(false)", dialog)
        self.assertNotIn("ui->type->setVisible(false)", dialog)
        self.assertNotIn("ui->type_l->setVisible(false)", dialog)
        # The dialog sizes to its content, capped to the screen.
        # (The scroll area's sizeHint caps itself below the full
        # content height, so the height comes from the column.)
        self.assertIn("void DialogEditProfile::resizeToContent()", dialog)
        self.assertIn("ui->left_w->sizeHint()", dialog)
        self.assertIn("availableGeometry()", dialog)
        # The layout must be forced to recompute before the sizeHint
        # is read: after a collapse/transport change the cached
        # sizeHint is still the old taller one, so the dialog would
        # keep its old height and the leftover space would stay.
        # The inner editor caches its own sizeHint, so it must be
        # cleared and activated from the inside out.
        self.assertIn("ui->left->activate()", dialog)
        self.assertIn("innerWidget->updateGeometry()", dialog)
        self.assertIn("innerLayout->activate()", dialog)
        # Nested sizeHints only settle on the next event loop, so
        # the sizing is re-checked once after it runs.
        self.assertIn("QTimer::singleShot(0, this", dialog)
        self.assertIn("m_resizeScheduled", dialog)
        # The Custom Config box must not stretch vertically like its
        # sibling (Maximum): when the dialog is taller than the
        # content it would otherwise balloon and spread the layout.
        ui_text = (ROOT / "ui" / "edit" / "dialog_edit_profile.ui").read_text(encoding="utf-8")
        m = re.search(r'name="custom_global_box".*?vsizetype="(\w+)"', ui_text, re.S)
        self.assertIsNotNone(m, "custom_global_box has a sizePolicy")
        self.assertEqual(m.group(1), "Maximum")
        # The SSH editor re-sizes the dialog after every visibility
        # change (section toggles, transport switch, auth change):
        # 1 definition + 4 call sites, asking the dialog to resize
        # (it owns the sizing, invoked by name).
        self.assertIn("void EditSSH::resizeDialogToContent()", edit)
        self.assertGreaterEqual(edit.count("resizeDialogToContent()"), 5)
        self.assertIn('invokeMethod(dlg, "resizeToContent"', edit)

    def test_ssh_2c_link_round_trip(self) -> None:
        # ssh://...?transport=payload&payload=<URL-encoded template>
        # &proxy=host:port&ssh_host=&ssh_port=[&check_response=0]
        # round-trips; payload also accepts a `b64:` form; the proxy
        # password and private keys are NEVER in links.
        link2bean = (ROOT / "fmt" / "Link2Bean.cpp").read_text(encoding="utf-8")
        parse = re.search(
            r"(?ms)SSHBean::TryParseLink\(.*?\n    \}",
            link2bean,
        )
        self.assertIsNotNone(parse, "SSHBean::TryParseLink must exist")
        body = parse.group(0)
        self.assertIn('"payload"', body)
        self.assertIn('"proxy"', body)
        self.assertIn('"ssh_host"', body)
        self.assertIn('"ssh_port"', body)
        self.assertIn('"check_response"', body)
        self.assertIn('"b64:"', body)
        self.assertIn("transport_payload", body)
        self.assertIn("transport_ssh_host", body)
        self.assertIn("transport_ssh_port", body)
        self.assertIn("transport_check_response", body)
        self.assertNotIn("transport_proxy_password", body)

        bean2link = (ROOT / "fmt" / "Bean2Link.cpp").read_text(encoding="utf-8")
        export = re.search(
            r"(?ms)SSHBean::ToShareLink\(\)(.*?)\n    \}",
            bean2link,
        )
        self.assertIsNotNone(export, "SSHBean::ToShareLink must exist")
        export_body = export.group(1)
        self.assertIn('addQueryItem("transport", "payload")', export_body)
        self.assertIn('addQueryItem("payload",', export_body)
        self.assertIn('addQueryItem("proxy",', export_body)
        self.assertIn('addQueryItem("ssh_host",', export_body)
        self.assertIn('addQueryItem("ssh_port",', export_body)
        self.assertIn('addQueryItem("check_response",', export_body)
        for leaked in ("private_key", "private_key_path", "passphrase", "transport_proxy_password"):
            self.assertNotIn(
                leaked,
                export_body,
                f"exported ssh:// link must never contain {leaked}",
            )

    def test_ssh_2d_ws_chain_link(self) -> None:
        # Phase 2d: one chain link (websocket.go) reuses sing-box's
        # own v2raywebsocket client — NewClient(ctx, dialer,
        # serverAddr, V2RayWebsocketOptions{Path, Headers},
        # tlsConfig) — whose DialContext() net.Conn IS the WS stream.
        # ws passes a nil TLS config; wss builds one with the same
        # common/tls stack 2b uses (SNI defaults to the front host).
        # MaxEarlyData is NOT needed for SSH and stays unset. Chain
        # order stays fixed (TLS first, then WS, then payload); the
        # outbound/connect() path is untouched.
        ws = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "websocket.go").read_text(
            encoding="utf-8"
        )
        self.assertTrue((ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "websocket.go").is_file())
        for marker in (
            "v2raywebsocket.NewClient",
            "V2RayWebsocketOptions",
            "buildWSOptions",
            "validateWSOptions",
            "wsLink",
            "tls.NewClientWithOptions",
            "buildTLSOptions",
            "resolveSNI",
            "MaxEarlyData",
        ):
            self.assertIn(marker, ws, f"websocket.go must contain {marker}")
        self.assertIn('"Host"', ws)
        # Path defaults to "/" and Host to the front host; a path
        # without a leading slash and a non-bare Host are rejected.
        self.assertIn('path = "/"', ws)
        self.assertIn("must start with", ws)
        self.assertIn("must be a bare host", ws)

        chain = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "chain.go").read_text(
            encoding="utf-8"
        )
        self.assertIn("TransportWS, TransportWSS:", chain)
        self.assertIn("wsLink(ctx, logger, serverAddr, transport)", chain)
        self.assertIn("validateWSOptions(transport)", chain)

        options = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "options.go").read_text(
            encoding="utf-8"
        )
        self.assertIn("TransportDirect, TransportTLS, TransportPayload, TransportWS, TransportWSS, TransportTLSPayload:", options)
        # NOTE (Phase 2e): tls+payload joined the accepted list —
        # only http (a GUI-side detour, Phase 2a) is still
        # unimplemented in the chain now. The 2e test below owns
        # the full list.
        self.assertIn("case TransportHTTP:", options)
        self.assertNotIn("TransportHTTP, TransportTLSPayload:", options)

    def test_ssh_2d_bridge(self) -> None:
        # Phase 2d: the reference WS->TCP bridge (tools/ws-ssh-bridge/)
        # is a standalone Go program with its own go.mod — NOT built
        # as part of wasla_core or the GUI build. It upgrades
        # GET <path> to WebSocket and pipes BINARY frames to sshd
        # (plain sshd cannot speak WS); a wrong path gets a 404 and
        # no upgrade. It uses github.com/coder/websocket v1.8.14 —
        # already in wasla_core's module graph — not a new WS lib.
        bridge = ROOT / "tools" / "ws-ssh-bridge"
        self.assertTrue((bridge / "main.go").is_file(), "bridge main.go must exist")
        self.assertTrue((bridge / "go.mod").is_file(), "bridge must have its own go.mod")
        self.assertTrue((bridge / "go.sum").is_file(), "bridge go.mod must be locked with a go.sum")
        self.assertTrue((bridge / "README.md").is_file(), "bridge must document how to run it")
        gomod = (bridge / "go.mod").read_text(encoding="utf-8")
        self.assertIn("module ws-ssh-bridge", gomod)
        self.assertIn("github.com/coder/websocket v1.8.14", gomod)
        main = (bridge / "main.go").read_text(encoding="utf-8")
        for marker in (
            "websocket.Accept",
            "websocket.MessageBinary",
            "--listen",
            "--path",
            "--ssh",
            "http.NotFound",
            "binary frames only",
        ):
            self.assertIn(marker, main, f"bridge main.go must contain {marker}")
        self.assertIn("InsecureSkipVerify", main)
        readme = (bridge / "README.md").read_text(encoding="utf-8")
        for marker in (
            "go build -o ws-ssh-bridge .",
            "Cloudflare Tunnel",
            "WebSocket (TLS)",
        ):
            self.assertIn(marker, readme, f"bridge README must mention {marker}")
        # The bridge must NOT be wired into the wasla_core or GUI
        # builds.
        self.assertNotIn("ws-ssh-bridge", (ROOT / "CMakeLists.txt").read_text(encoding="utf-8"))
        core = (ROOT / "go" / "cmd" / "wasla_core" / "core.go").read_text(encoding="utf-8")
        self.assertNotIn("ws-ssh-bridge", core)

    def test_ssh_2d_gui_ws(self) -> None:
        # Phase 2d: the editor offers WebSocket as transport index 4
        # and WebSocket (TLS) as 5 (0 Direct, 1 SSL (SNI), 2 HTTP
        # proxy, 3 Custom payload) with path + Host header + extra
        # headers fields; wss reuses the 2b TLS field group. The
        # front endpoint is the profile Address/Port (shown disabled
        # in the proxy fields, like payload mode), and the real sshd
        # host/port fields are shared with payload mode. The bean
        # persists the ws fields and clears them on switch-away.
        bean = (ROOT / "fmt" / "SSHBean.hpp").read_text(encoding="utf-8")
        for field in (
            "transport_ws_path",
            "transport_ws_host",
            "transport_ws_headers",
        ):
            self.assertIn(field, bean, f"SSHBean must persist {field}")
        self.assertIn(
            '"transport_ws_path", &transport_ws_path, itemType::string',
            bean,
        )
        self.assertIn('QString transport_ws_path = "/";', bean)

        ui = (ROOT / "ui" / "edit" / "edit_ssh.ui").read_text(encoding="utf-8")
        self.assertIn("WebSocket", ui)
        self.assertIn("WebSocket (TLS)", ui)
        for widget in ("ws_path", "ws_host", "ws_headers", "ws_note"):
            self.assertIn(f'name="{widget}"', ui, f"edit_ssh.ui must have {widget}")
        self.assertIn("tools/ws-ssh-bridge/", ui)

        edit = (ROOT / "ui" / "edit" / "edit_ssh.cpp").read_text(encoding="utf-8")
        self.assertIn('isWss ? "wss" : "ws"', edit)
        self.assertIn('"ws"', edit)
        self.assertIn("currentIndex() == 4", edit)
        self.assertIn("currentIndex() == 5", edit)
        self.assertIn("transport_ws_path", edit)
        self.assertIn("transport_ws_host", edit)
        self.assertIn("transport_ws_headers", edit)

        box = (ROOT / "fmt" / "Bean2CoreObj_box.cpp").read_text(encoding="utf-8")
        emit = re.search(
            r"(?ms)SSHBean::BuildCoreObjSingBox\(\)(.*?)\n    \}\n\}",
            box,
        )
        self.assertIsNotNone(emit, "SSHBean::BuildCoreObjSingBox must exist")
        body = emit.group(1)
        self.assertIn('transport_type == "ws" || transport_type == "wss"', body)
        self.assertIn('{"type", transport_type}', body)
        self.assertIn('"ws_path"', body)
        self.assertIn('"ws_host"', body)
        self.assertIn('"ws_headers"', body)

    def test_ssh_2d_ws_config_samples(self) -> None:
        # The sample configs are exactly what the bean emits for a
        # ws profile (bridge on 18083, sshd on 2222) and a wss
        # profile (TLS front on 18443, sshd on 2222); `wasla_core
        # check` validates them against the real sing-box parser
        # (see verification notes).
        import json

        ws_sample = json.loads(
            (ROOT / "test" / "ssh-ws-outbound-sample.json").read_text(
                encoding="utf-8"
            )
        )
        ssh = next(o for o in ws_sample["outbounds"] if o["type"] == "ssh")
        self.assertEqual(ssh["server"], "127.0.0.1")
        self.assertEqual(ssh["server_port"], 18083)
        transport = ssh["transport"]
        self.assertEqual(transport["type"], "ws")
        self.assertEqual(transport["ws_path"], "/ws")
        self.assertEqual(transport["ws_host"], "127.0.0.1")
        self.assertEqual(transport["ws_headers"], {"User-Agent": "Wasla/2.0"})
        self.assertEqual(transport["ssh_host"], "127.0.0.1")
        self.assertEqual(transport["ssh_port"], 2222)

        wss_sample = json.loads(
            (ROOT / "test" / "ssh-wss-outbound-sample.json").read_text(
                encoding="utf-8"
            )
        )
        ssh = next(o for o in wss_sample["outbounds"] if o["type"] == "ssh")
        self.assertEqual(ssh["server"], "127.0.0.1")
        self.assertEqual(ssh["server_port"], 18443)
        transport = ssh["transport"]
        self.assertEqual(transport["type"], "wss")
        self.assertEqual(transport["ws_path"], "/")
        self.assertEqual(transport["sni"], "localhost")
        self.assertTrue(transport["insecure"])
        self.assertEqual(transport["alpn"], ["h2", "http/1.1"])
        self.assertEqual(transport["utls_fingerprint"], "chrome")
        self.assertEqual(transport["ssh_host"], "127.0.0.1")
        self.assertEqual(transport["ssh_port"], 2222)

        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(
            encoding="utf-8"
        )
        # The real sshd host must be resolved directly for ws/wss
        # too, not just payload.
        self.assertIn('transport_type == "ws"', builder)
        self.assertIn('transport_type == "wss"', builder)

    def test_ssh_2d_link_round_trip(self) -> None:
        # ssh://...?transport=ws|wss&path=/...&host=<WS Host header>
        # [&sni=...&insecure=1&alpn=...&utls=... for wss]
        # [&ssh_host=&ssh_port=] round-trips; extra ws_headers are
        # not in links (editor-only); private keys are NEVER in links.
        link2bean = (ROOT / "fmt" / "Link2Bean.cpp").read_text(encoding="utf-8")
        parse = re.search(
            r"(?ms)SSHBean::TryParseLink\(.*?\n    \}",
            link2bean,
        )
        self.assertIsNotNone(parse, "SSHBean::TryParseLink must exist")
        body = parse.group(0)
        self.assertIn('"ws"', body)
        self.assertIn('"wss"', body)
        self.assertIn('"path"', body)
        self.assertIn('"host"', body)
        self.assertIn("transport_ws_path", body)
        self.assertIn("transport_ws_host", body)

        bean2link = (ROOT / "fmt" / "Bean2Link.cpp").read_text(encoding="utf-8")
        export = re.search(
            r"(?ms)SSHBean::ToShareLink\(\)(.*?)\n    \}",
            bean2link,
        )
        self.assertIsNotNone(export, "SSHBean::ToShareLink must exist")
        export_body = export.group(1)
        self.assertIn('addQueryItem("transport", transport_type)', export_body)
        self.assertIn('addQueryItem("path",', export_body)
        self.assertIn('addQueryItem("host",', export_body)
        for leaked in ("private_key", "private_key_path", "passphrase", "transport_ws_headers"):
            self.assertNotIn(
                leaked,
                export_body,
                f"exported ssh:// link must never contain {leaked}",
            )

    def test_ssh_2e_tls_payload_chain(self) -> None:
        # Phase 2e: composition of 2b + 2c, no new dialer code.
        # buildChain appends BOTH existing links in order for
        # tls+payload — tlsLink first, payloadLink second — so the
        # payload is written INSIDE the TLS stream (chain.go pins
        # the fixed order: TLS first, then WS, then payload).
        # validateTransport accepts tls+payload now; http stays a
        # GUI-side detour (2a) and is the only known type still
        # rejected in the chain. The Go-level order proof lives in
        # sshx/chain_test.go (outer dialer = payloadDialer wrapping
        # a tls.Dialer); this test pins the source shape.
        chain = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "chain.go").read_text(
            encoding="utf-8"
        )
        self.assertIn("TransportTLSPayload:", chain)
        case = re.search(
            r"(?ms)case TransportTLSPayload:(.*?)\n\t\}",
            chain,
        )
        self.assertIsNotNone(case, "buildChain must have a tls+payload case")
        body = case.group(1)
        self.assertIn("tlsLink(logger, serverAddr, transport)", body)
        self.assertIn("payloadLink(ctx, logger, serverAddr, transport)", body)
        # TLS link appended BEFORE the payload link — the order is
        # the whole feature.
        self.assertLess(
            body.index("tlsLink(logger, serverAddr, transport)"),
            body.index("payloadLink(ctx, logger, serverAddr, transport)"),
            "tls+payload must append the TLS link before the payload link",
        )
        self.assertNotIn("func tlsPayloadLink", chain)

        options = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "options.go").read_text(
            encoding="utf-8"
        )
        self.assertIn("TransportDirect, TransportTLS, TransportPayload, TransportWS, TransportWSS, TransportTLSPayload:", options)
        self.assertIn("case TransportHTTP:", options)
        self.assertNotIn("TransportHTTP, TransportTLSPayload:", options)
        # No new transport fields: the composition reuses the 2b
        # TLS fields + the 2c payload fields.
        self.assertIn('json:"payload,omitempty"', options)
        self.assertIn('json:"ssh_host,omitempty"', options)
        self.assertIn('json:"check_response,omitempty"', options)

        self.assertTrue(
            (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "chain_test.go").is_file(),
            "sshx/chain_test.go must pin the tls+payload link order",
        )
        chain_test = (ROOT / "go" / "cmd" / "wasla_core" / "sshx" / "chain_test.go").read_text(
            encoding="utf-8"
        )
        self.assertIn("TestBuildChainTLSPayloadOrder", chain_test)
        self.assertIn("*payloadDialer", chain_test)
        self.assertIn("tls.Dialer", chain_test)

    def test_ssh_2e_tls_payload_emission(self) -> None:
        # Phase 2e: the bean emits a `transport` object that is the
        # union of the tls and payload emissions — type
        # "tls+payload" + sni/insecure/alpn/utls + payload +
        # ssh_host/ssh_port + check_response — while the outbound's
        # own server/server_port stay the FRONT (the TLS terminator,
        # the profile Address/Port). The sample config is exactly
        # what the bean emits; `wasla_core check` validates it
        # against the real sing-box parser (see verification notes).
        # No new bean fields: the composition reuses the 2b + 2c
        # fields.
        import json

        bean = (ROOT / "fmt" / "SSHBean.hpp").read_text(encoding="utf-8")
        self.assertIn("tls+payload", bean)

        sample = json.loads(
            (ROOT / "test" / "ssh-tls-payload-outbound-sample.json").read_text(
                encoding="utf-8"
            )
        )
        ssh = next(o for o in sample["outbounds"] if o["type"] == "ssh")
        self.assertEqual(ssh["server"], "127.0.0.1")
        self.assertEqual(ssh["server_port"], 18443)
        transport = ssh["transport"]
        self.assertEqual(transport["type"], "tls+payload")
        self.assertEqual(transport["sni"], "localhost")
        self.assertTrue(transport["insecure"])
        self.assertEqual(transport["alpn"], ["h2", "http/1.1"])
        self.assertEqual(transport["utls_fingerprint"], "chrome")
        self.assertEqual(
            transport["payload"],
            "CONNECT [host_port] HTTP/1.1[crlf]Host: [host_port][crlf][crlf]",
        )
        self.assertEqual(transport["ssh_host"], "127.0.0.1")
        self.assertEqual(transport["ssh_port"], 2222)
        self.assertTrue(transport["check_response"])

        box = (ROOT / "fmt" / "Bean2CoreObj_box.cpp").read_text(encoding="utf-8")
        emit = re.search(
            r"(?ms)SSHBean::BuildCoreObjSingBox\(\)(.*?)\n    \}\n\}",
            box,
        )
        self.assertIsNotNone(emit, "SSHBean::BuildCoreObjSingBox must exist")
        body = emit.group(1)
        self.assertIn('transport_type == "tls+payload"', body)
        self.assertIn('{"type", "tls+payload"}', body)
        self.assertIn('"payload", transport_payload', body)
        self.assertIn('"sni"', body)
        self.assertIn('"insecure"', body)
        self.assertIn('"alpn"', body)
        self.assertIn('"utls_fingerprint"', body)
        self.assertIn('"ssh_host"', body)
        self.assertIn('"ssh_port"', body)
        self.assertIn('"check_response"', body)
        self.assertIn("Custom payload is empty", body)

    def test_ssh_2e_gui_tls_payload(self) -> None:
        # Phase 2e: the editor offers Payload + SSL as transport
        # index 6 (0 Direct, 1 SSL (SNI), 2 HTTP proxy, 3 Custom
        # payload, 4 WebSocket, 5 WebSocket (TLS)) and shows BOTH
        # field groups together — the 2b TLS group AND the 2c
        # payload group (preset menu, text area, legend, sshd
        # host/port, response-check toggle) — reusing the existing
        # widgets, no duplicates. Switching away clears both
        # groups' fields, same convention as the other modes.
        ui = (ROOT / "ui" / "edit" / "edit_ssh.ui").read_text(encoding="utf-8")
        self.assertIn("Payload + SSL", ui)
        self.assertIn('name="tls_payload_note"', ui)
        self.assertIn("INSIDE the TLS stream", ui)

        edit = (ROOT / "ui" / "edit" / "edit_ssh.cpp").read_text(encoding="utf-8")
        self.assertIn('bean->transport_type = "tls+payload"', edit)
        self.assertIn("currentIndex() == 6", edit)
        self.assertIn("isTlsPayload", edit)
        self.assertIn("isTls || isWss || isTlsPayload", edit)
        self.assertIn("isPayload || isTlsPayload", edit)
        self.assertIn("isPayload || isWs || isTlsPayload", edit)

    def test_ssh_2e_link_round_trip(self) -> None:
        # ssh://...?transport=tls+payload&sni=...&insecure=1&alpn=...
        # &utls=...&payload=<URL-encoded template>&proxy=host:port
        # &ssh_host=&ssh_port=[&check_response=0] round-trips —
        # the union of the tls and payload link forms. The payload
        # also accepts a `b64:` form; proxy passwords and private
        # keys are NEVER in links.
        link2bean = (ROOT / "fmt" / "Link2Bean.cpp").read_text(encoding="utf-8")
        parse = re.search(
            r"(?ms)SSHBean::TryParseLink\(.*?\n    \}",
            link2bean,
        )
        self.assertIsNotNone(parse, "SSHBean::TryParseLink must exist")
        body = parse.group(0)
        self.assertIn('"tls+payload"', body)
        self.assertIn('"sni"', body)
        self.assertIn('"utls"', body)
        self.assertIn('"payload"', body)
        self.assertIn('"proxy"', body)
        self.assertIn('"ssh_host"', body)
        self.assertIn('"ssh_port"', body)
        self.assertIn('"check_response"', body)
        self.assertIn('"b64:"', body)
        self.assertIn("transport_payload", body)
        self.assertNotIn("transport_proxy_password", body)

        bean2link = (ROOT / "fmt" / "Bean2Link.cpp").read_text(encoding="utf-8")
        export = re.search(
            r"(?ms)SSHBean::ToShareLink\(\)(.*?)\n    \}",
            bean2link,
        )
        self.assertIsNotNone(export, "SSHBean::ToShareLink must exist")
        export_body = export.group(1)
        self.assertIn('addQueryItem("transport", "tls+payload")', export_body)
        self.assertIn('addQueryItem("sni",', export_body)
        self.assertIn('addQueryItem("utls",', export_body)
        self.assertIn('addQueryItem("payload",', export_body)
        self.assertIn('addQueryItem("proxy",', export_body)
        self.assertIn('addQueryItem("ssh_host",', export_body)
        self.assertIn('addQueryItem("ssh_port",', export_body)
        self.assertIn('addQueryItem("check_response",', export_body)
        for leaked in ("private_key", "private_key_path", "passphrase", "transport_proxy_password"):
            self.assertNotIn(
                leaked,
                export_body,
                f"exported ssh:// link must never contain {leaked}",
            )

    def test_ssh_2e_config_builder_dns(self) -> None:
        # Phase 2e: ConfigBuilder resolves the real sshd host
        # (transport_ssh_host) directly for tls+payload too — the
        # payload inside the TLS stream names it, same as payload.
        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(
            encoding="utf-8"
        )
        self.assertIn('transport_type == "tls+payload"', builder)

    def test_host_profile_routes_storage(self) -> None:
        # Phase A (host -> profile routing): the table is stored as a
        # JSON string on Routing, like custom / custom_route_global.
        datastore = (ROOT / "main" / "WaslaGui_DataStore.hpp").read_text(
            encoding="utf-8"
        )
        self.assertIn('QString host_profile_routes = "[]";', datastore)

        gui = (ROOT / "main" / "WaslaGui.cpp").read_text(encoding="utf-8")
        self.assertIn(
            '_add(new configItem("host_profile_routes", '
            "&this->host_profile_routes, itemType::string));",
            gui,
        )

    def test_host_profile_routes_config_builder(self) -> None:
        # Phase A: BuildHostProfileRoutes emits each referenced profile
        # as a route-<id> outbound and a per-row rule, ahead of the user
        # proxy/direct/block rules (first-match-wins).
        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(
            encoding="utf-8"
        )
        helper = re.search(
            r"(?ms)void BuildHostProfileRoutes\(.*?\n    \}\n",
            builder,
        )
        self.assertIsNotNone(
            helper, "BuildHostProfileRoutes must exist in ConfigBuilder.cpp"
        )
        body = helper.group(0)

        # Malformed JSON is treated as empty, never a hard fail.
        self.assertIn("QJsonDocument::fromJson", body)
        self.assertIn("if (!doc.isArray()) return;", body)
        # Row validation: empty pattern, missing/non-numeric profile_id.
        self.assertIn('if (pattern.isEmpty()) continue;', body)
        self.assertIn('if (!row["profile_id"].isDouble()) continue;', body)
        # Deleted profile: GetProfile returns null -> skip row.
        self.assertIn("profileManager->GetProfile(profileId)", body)
        self.assertIn("if (ent == nullptr) continue;", body)
        # Chains ARE route targets now: members resolve like BuildChain
        # (in-to-out list reversed), each member is emitted under
        # route-<chainId>-<memberId>, and the rule points at the
        # returned head tag (outermost member). A deleted/missing
        # member, an empty chain, or a chain-in-chain skips the row,
        # never a hard fail. Two rows for the same target share one
        # emission via the emitted map (profile id -> rule tag).
        self.assertIn('if (ent->type == "chain") {', body)
        self.assertNotIn('if (ent->type == "chain") continue;', body)
        self.assertIn('auto prefix = "route-" + Int2String(profileId);', body)
        self.assertIn(
            "BuildChainInternal(1, members, status, {}, prefix);", body
        )
        self.assertIn('if (m == nullptr || m->type == "chain")', body)
        self.assertIn("QMap<int, QString> emitted;", body)
        self.assertIn("emitted[profileId] = tag;", body)
        self.assertIn("tag = emitted[profileId];", body)
        # Started profile dedupes to the main outbound (tagProxy, i.e.
        # "proxy"); the same profile in two rows is emitted once.
        self.assertIn("if (profileId == status->ent->id)", body)
        self.assertIn("tag = tagProxy;", body)
        self.assertIn("emitted.contains(profileId)", body)
        # Route-target outbounds go through the chain path with an exact
        # route-<id> tag, and the main profile's traffic stat is
        # saved/restored around the build.
        self.assertIn('"route-" + Int2String(profileId)', body)
        self.assertIn("BuildChainInternal(1, {ent}, status, tag);", body)
        self.assertIn(
            "auto savedOutboundStat = status->result->outboundStat;", body
        )
        self.assertIn(
            "status->result->outboundStat = savedOutboundStat;", body
        )
        # Domain patterns mirror to the remote-DNS list (resolved via the
        # main proxy, not the route target), like proxy_domain.
        self.assertIn("status->domainListDNSRemote += pattern;", body)
        # Per-row rules use make_rule with a single-item list and point
        # at the target tag.
        self.assertIn("make_rule({pattern}, isIP)", body)
        self.assertIn('r["outbound"] = tag;', body)

        # The tag override must win over the g-<id> rename for a
        # single-profile call, and a route target that is already global
        # under another tag must still get its own outbound.
        chain = re.search(
            r"(?ms)QString BuildChainInternal\(.*?\n    \}\n",
            builder,
        )
        self.assertIsNotNone(chain, "BuildChainInternal must exist")
        chain_body = chain.group(0)
        self.assertIn('tagOut = "g-" + Int2String(ent->id);', chain_body)
        override = 'if (!tagOverride.isEmpty()) {\n                tagOut = tagOverride;\n            }'
        self.assertIn(override, chain_body)
        self.assertLess(
            chain_body.index('tagOut = "g-"'),
            chain_body.index("tagOut = tagOverride;"),
            "the route-<id> override must win over the g-<id> rename",
        )
        self.assertIn(
            "tagOverride.isEmpty() && tagPrefix.isEmpty() && status->globalProfiles.contains(ent->id)",
            chain_body,
        )
        # tagPrefix gives each member of a chain route target its own
        # route-<chainId>-<id> tag and wins over the g-<id> rename,
        # like tagOverride does for single profiles.
        self.assertIn(
            'tagOut = tagPrefix + "-" + Int2String(ent->id);', chain_body
        )

        # Call site: after the direct/bypass/block outbounds and before
        # the outbounds are snapshotted into coreConfig, so the
        # route-target outbounds exist in the emitted config; the rules
        # land before the user proxy/direct/block rules.
        call = "BuildHostProfileRoutes(status, tagProxy, make_rule);"
        self.assertIn(call, builder)
        self.assertLess(
            builder.index(call),
            builder.index('coreConfig.insert("outbounds", status->outbounds)'),
        )
        self.assertLess(
            builder.index(call),
            builder.index("// final add user rule"),
        )

    def test_host_route_sample_config(self) -> None:
        # The sample is what BuildHostProfileRoutes generates for one
        # row {"pattern": "example.com", "profile_id": 12}: a route-12
        # outbound plus a rule pointing at it. `wasla_core check`
        # validates it against the real sing-box parser (see
        # verification notes); this test pins the shape statically.
        import json

        sample = json.loads(
            (ROOT / "test" / "host-route-sample.json").read_text(
                encoding="utf-8"
            )
        )
        tags = {o["tag"] for o in sample["outbounds"]}
        self.assertIn("route-12", tags)
        self.assertIn("proxy", tags)
        route = next(
            o for o in sample["outbounds"] if o["tag"] == "route-12"
        )
        self.assertEqual(route["type"], "socks")
        rule = next(
            r
            for r in sample["route"]["rules"]
            if r.get("outbound") == "route-12"
        )
        self.assertEqual(rule["domain_suffix"], ["example.com"])
        for r in sample["route"]["rules"]:
            self.assertIn(
                r["outbound"],
                tags,
                "every route rule must point at an outbound in the config",
            )
        for r in sample["dns"]["rules"]:
            self.assertIn(
                r["server"],
                {s["tag"] for s in sample["dns"]["servers"]},
                "every dns rule must point at a dns server in the config",
            )

    def test_host_route_chain_sample_config(self) -> None:
        # A chain route target {"pattern": "example.com",
        # "profile_id": 20} with members [11, 12] (in-to-out): the head
        # is the outermost member (12), so the rule points at
        # route-20-12 and that outbound detours to the inner member
        # route-20-11. Same shape pins as the single-profile sample;
        # `wasla_core check` validates it (see verification notes).
        import json

        sample = json.loads(
            (ROOT / "test" / "host-route-chain-sample.json").read_text(
                encoding="utf-8"
            )
        )
        tags = {o["tag"] for o in sample["outbounds"]}
        self.assertIn("route-20-12", tags)
        self.assertIn("route-20-11", tags)
        self.assertIn("proxy", tags)
        head = next(
            o for o in sample["outbounds"] if o["tag"] == "route-20-12"
        )
        self.assertEqual(head["type"], "socks")
        self.assertEqual(head["detour"], "route-20-11")
        inner = next(
            o for o in sample["outbounds"] if o["tag"] == "route-20-11"
        )
        self.assertEqual(inner["type"], "socks")
        self.assertNotIn("detour", inner)
        rule = next(
            r
            for r in sample["route"]["rules"]
            if r.get("outbound") == "route-20-12"
        )
        self.assertEqual(rule["domain_suffix"], ["example.com"])
        for r in sample["route"]["rules"]:
            self.assertIn(
                r["outbound"],
                tags,
                "every route rule must point at an outbound in the config",
            )
        for r in sample["dns"]["rules"]:
            self.assertIn(
                r["server"],
                {s["tag"] for s in sample["dns"]["servers"]},
                "every dns rule must point at a dns server in the config",
            )

    def test_host_profile_routes_gui(self) -> None:
        # Phase B: the Routing Settings dialog shows the Host -> Profile
        # table and round-trips it through the storage field.
        dialog = (ROOT / "ui" / "dialog_manage_routes.cpp").read_text(
            encoding="utf-8"
        )
        header = (ROOT / "ui" / "dialog_manage_routes.h").read_text(
            encoding="utf-8"
        )
        ui = (ROOT / "ui" / "dialog_manage_routes.ui").read_text(
            encoding="utf-8"
        )
        # A QTableWidget with Pattern | Profile columns, plus Add /
        # Remove buttons, built in code into a .ui layout placeholder.
        self.assertIn("QTableWidget *hostProfileTable;", header)
        self.assertIn('hostProfileLayout', ui)
        self.assertIn('setHorizontalHeaderLabels({tr("Pattern"), tr("Profile")})', dialog)
        self.assertIn('hostProfileAddBtn', dialog)
        self.assertIn('hostProfileRemoveBtn', dialog)
        # Picker: current-group profiles, chains included (labelled
        # " (chain)"), display name via DisplayName(), id in the item
        # data (Qt::UserRole). A chain whose members are all gone is
        # not offered; the empty-state tooltip no longer says
        # "non-chain".
        self.assertIn("dataStore->current_group", dialog)
        self.assertNotIn('if (ent->type == "chain") continue;', dialog)
        self.assertIn('label += tr(" (chain)");', dialog)
        self.assertIn("hasMember", dialog)
        self.assertIn('"No profiles in this group"', dialog)
        self.assertNotIn("No non-chain profiles", dialog)
        self.assertIn("ent->bean->DisplayName()", dialog)
        self.assertIn("combo->currentData(Qt::UserRole)", dialog)
        # A stored row whose profile is gone stays visible as a
        # placeholder so it can be removed.
        self.assertIn('"Unknown profile (id %1)"', dialog)
        # Wired into UpdateDisplayRouting / SaveDisplayRouting, and
        # profile_id is serialized as a JSON NUMBER (a string is
        # treated as malformed and skipped by ConfigBuilder).
        self.assertIn("refreshHostProfileTable(conf->host_profile_routes);", dialog)
        self.assertIn("conf->host_profile_routes = serializeHostProfileTable();", dialog)
        self.assertIn('{"pattern", pattern}, {"profile_id", profileId}', dialog)
        # DisplayRouting gains the rule count line.
        gui = (ROOT / "main" / "WaslaGui.cpp").read_text(encoding="utf-8")
        self.assertIn("[Host → Profile] %9 rules", gui)

    def test_openvpn_bean_registered(self) -> None:
        # Phase A (OpenVPN core): the bean must be reachable from every
        # wiring point, or the type silently becomes an invalid bean.
        # The editor dialog wiring is asserted in
        # test_openvpn_editor_dialog (Phase B).
        database = (ROOT / "db" / "Database.cpp").read_text(encoding="utf-8")
        self.assertIn('type == "openvpn"', database)
        self.assertIn("new WaslaGui_fmt::OpenVPNBean()", database)

        proxy_entity = (ROOT / "db" / "ProxyEntity.hpp").read_text(encoding="utf-8")
        self.assertIn("class OpenVPNBean;", proxy_entity)
        self.assertIn("OpenVPNBean() const", proxy_entity)

        includes = (ROOT / "fmt" / "includes.h").read_text(encoding="utf-8")
        self.assertIn('#include "OpenVPNBean.hpp"', includes)

        bean = (ROOT / "fmt" / "OpenVPNBean.hpp").read_text(encoding="utf-8")
        self.assertIn('QString DisplayType() override { return "OpenVPN"; };', bean)
        # TLS-only v1: no static-key mode, no cipher field (sing-box
        # rejects `cipher` in TLS mode — see the mapper test below).
        self.assertIn('"mode", &mode', bean)
        self.assertIn('"network", &network', bean)
        self.assertIn('"ca_text", &ca_text', bean)
        self.assertIn('"tls_wrap_type", &tls_wrap_type', bean)

    def test_openvpn_editor_dialog(self) -> None:
        # Phase B (OpenVPN editor): the profile opens in its own
        # editor (PR #30 SSH-editor style: two-column compact layout,
        # collapsible sections, only relevant fields shown), the type
        # is offered when creating a profile, and onStart/onEnd map
        # every bean field — so an imported profile round-trips
        # through the editor unchanged.
        for name in (
            "edit_openvpn.h",
            "edit_openvpn.cpp",
            "edit_openvpn.ui",
        ):
            self.assertTrue(
                (ROOT / "ui" / "edit" / name).is_file(), f"ui/edit/{name} must exist"
            )
        self.assertIn("ui/edit/edit_openvpn.h", self.cmake)
        self.assertIn("ui/edit/edit_openvpn.cpp", self.cmake)
        self.assertIn("ui/edit/edit_openvpn.ui", self.cmake)

        dialog = (ROOT / "ui" / "edit" / "dialog_edit_profile.cpp").read_text(
            encoding="utf-8"
        )
        self.assertIn('#include "ui/edit/edit_openvpn.h"', dialog)
        self.assertIn('LOAD_TYPE("openvpn")', dialog)
        self.assertIn('type == "openvpn"', dialog)
        self.assertIn("new EditOpenVPN(this)", dialog)

        ui = (ROOT / "ui" / "edit" / "edit_openvpn.ui").read_text(encoding="utf-8")
        for widget in (
            "server_section_toggle",
            "server_section",
            "auth_section_toggle",
            "auth_section",
            "tls_section_toggle",
            "tls_section",
            "options_section_toggle",
            "options_section",
            "network",
            "extra_remotes",
            "remote_random",
            "auth_user_pass",
            "auth_fields",
            "username",
            "password",
            "auth_empty_note",
            "material_note",
            "material_note2",
            "ca_mode",
            "ca_text",
            "ca_path",
            "ca_path_browse",
            "cert_mode",
            "cert_text",
            "cert_path",
            "cert_path_browse",
            "key_mode",
            "key_text",
            "key_path",
            "key_path_browse",
            "tls_wrap_type",
            "tls_wrap_group",
            "tls_wrap_mode",
            "tls_wrap_key",
            "tls_wrap_key_path",
            "tls_wrap_key_path_browse",
            "tls_wrap_direction_row",
            "tls_wrap_direction",
            "tls_server_name",
            "tls_remote_cert",
            "tls_remote_cert_eku",
            "data_ciphers",
            "data_ciphers_fallback",
            "auth",
            "compression",
            "compression_lzo",
            "topology",
            "mtu",
            "mss_fix",
            "fragment",
            "explicit_exit_notify",
            "route_metric",
            "redirect_gateway",
            "redirect_gateway_flags",
            "redirect_private",
            "route_no_pull",
            "block_ipv6",
        ):
            self.assertIn(f'name="{widget}"', ui, f"edit_openvpn.ui must have {widget}")
        for label in ("udp", "tcp", "tls-auth", "tls-crypt", "tls-crypt-v2"):
            self.assertIn(label, ui)
        # The empty-credentials note names the consequence: the
        # .ovpn file never carries the pair, and nothing prompts for
        # it at connect time.
        self.assertIn("fill them in", ui)
        # The Options section starts collapsed: the dialog is already
        # tall with Server / Authentication / TLS & keys open.
        self.assertIn('name="options_section_toggle"', ui)
        self.assertIn('name="options_section"', ui)

        edit = (ROOT / "ui" / "edit" / "edit_openvpn.cpp").read_text(encoding="utf-8")
        self.assertIn("ent->OpenVPNBean()", edit)
        for fragment in (
            "bean->network",
            "bean->extra_remotes",
            "bean->remote_random",
            "bean->auth_user_pass",
            "bean->username",
            "bean->password",
            "bean->ca_text",
            "bean->ca_path",
            "bean->cert_text",
            "bean->cert_path",
            "bean->key_text",
            "bean->key_path",
            "bean->tls_wrap_type",
            '"tls_auth"',
            '"tls_crypt"',
            '"tls_crypt_v2"',
            "bean->tls_wrap_key",
            "bean->tls_wrap_key_path",
            "bean->tls_wrap_direction",
            "bean->tls_server_name",
            "bean->tls_remote_cert",
            "bean->tls_remote_cert_eku",
            "bean->data_ciphers",
            "bean->data_ciphers_fallback",
            "bean->auth",
            "bean->compression",
            "bean->compression_lzo",
            "bean->topology",
            "bean->mtu",
            "bean->mss_fix",
            "bean->fragment",
            "bean->explicit_exit_notify",
            "bean->route_metric",
            "bean->redirect_gateway",
            "bean->redirect_gateway_flags",
            "bean->redirect_private",
            "bean->route_no_pull",
            "bean->block_ipv6",
        ):
            self.assertIn(fragment, edit, f"editor must map {fragment}")
        # TLS-only v1: no `cipher` field anywhere in the editor.
        self.assertNotIn("bean->cipher", edit)
        # Only relevant fields shown: the key-direction row is
        # tls-auth only, and the empty-credentials note is shown
        # when auth-user-pass is on but the pair is incomplete.
        self.assertIn("ui->tls_wrap_direction_row->setVisible(idx == 1)", edit)
        self.assertIn("auth_empty_note", edit)
        # Same convention as the SSH editor: switching a mode off
        # clears the fields that belonged to it, so nothing stale is
        # kept (or emitted).
        self.assertIn("bean->username.clear()", edit)
        self.assertIn("bean->tls_wrap_key.clear()", edit)
        self.assertIn("bean->tls_wrap_direction.clear()", edit)

        # Chain UI: the chain editor only excludes chains themselves,
        # so an OpenVPN profile can already be picked as a member —
        # the select-mode picker has no type filter either.
        chain = (ROOT / "ui" / "edit" / "edit_chain.cpp").read_text(encoding="utf-8")
        self.assertIn('_ent->type != "chain"', chain)
        self.assertNotIn("openvpn", chain)
        mainwindow = (ROOT / "ui" / "mainwindow.cpp").read_text(encoding="utf-8")
        self.assertIn("emit profile_selected(id)", mainwindow)

    def test_openvpn_build_tag(self) -> None:
        # wasla_core must be built with with_openvpn: without it the
        # endpoint registry is a stub that fails at runtime. The tag
        # list lives in exactly one place (libs/build_go.sh).
        build_go = (ROOT / "libs" / "build_go.sh").read_text(encoding="utf-8")
        self.assertIn("with_openvpn", build_go)
        self.assertIn(
            "with_clash_api,with_gvisor,with_quic,with_wireguard,with_openvpn,with_utls",
            build_go,
        )

        tag_lists = []
        test_file = ROOT / "test" / "test_repository_integrity.py"
        for path in ROOT.rglob("*"):
            if ".git" in path.parts or not path.is_file():
                continue
            if path == test_file:
                continue  # this test itself names the tag string
            try:
                content = path.read_text(encoding="utf-8", errors="strict")
            except (UnicodeDecodeError, OSError):
                continue
            if "with_clash_api" in content:
                tag_lists.append(path)
                self.assertIn(
                    "with_openvpn",
                    content,
                    f"{path} lists core build tags without with_openvpn",
                )
        self.assertEqual(
            [ROOT / "libs" / "build_go.sh"],
            tag_lists,
            "the core build-tag list must live in exactly one file",
        )

    def test_openvpn_endpoint_json_shape(self) -> None:
        # The VPNGate directives (dev tun, proto tcp, remote
        # public-vpn-90.opengw.net 443, cipher + data-ciphers
        # AES-128-CBC, auth SHA1, inline CA/cert/key, no user/pass)
        # must map to exactly this openvpn-client endpoint object.
        import json

        sample = json.loads(
            (ROOT / "test" / "openvpn-endpoint-sample.json").read_text(
                encoding="utf-8"
            )
        )
        endpoints = sample["endpoints"]
        self.assertEqual(len(endpoints), 1)
        endpoint = endpoints[0]
        self.assertEqual(
            endpoint,
            {
                "type": "openvpn-client",
                "tag": "proxy",
                "mode": "tls",
                "network": "tcp",
                "servers": [
                    {"server": "public-vpn-90.opengw.net", "server_port": 443}
                ],
                "tls": {
                    "certificate": [
                        "-----BEGIN CERTIFICATE-----\n"
                        "DUMMY-CA-CERTIFICATE-DO-NOT-USE\n"
                        "-----END CERTIFICATE-----"
                    ],
                    "client_certificate": [
                        "-----BEGIN CERTIFICATE-----\n"
                        "DUMMY-CLIENT-CERTIFICATE-DO-NOT-USE\n"
                        "-----END CERTIFICATE-----"
                    ],
                    "client_key": [
                        "-----BEGIN PRIVATE KEY-----\n"
                        "DUMMY-CLIENT-PRIVATE-KEY-DO-NOT-USE\n"
                        "-----END PRIVATE KEY-----"
                    ],
                },
                "data_ciphers": ["AES-128-CBC"],
                "data_ciphers_fallback": "AES-128-CBC",
                "auth": "SHA1",
                # Slow servers (public VPNGate through a detour) need
                # longer than sing-box's 60s default handshake deadline.
                "handshake_window": "120s",
            },
        )
        # No `cipher`: sing-box rejects it in TLS mode. No
        # username/password: the file's auth-user-pass is commented out.
        self.assertNotIn("cipher", endpoint)
        self.assertNotIn("username", endpoint)
        self.assertNotIn("password", endpoint)
        # The endpoint is the default route target.
        self.assertEqual(sample["route"]["final"], "proxy")

        # The mapper must emit exactly these fields (and never a bare
        # `cipher` in TLS mode).
        box = (ROOT / "fmt" / "Bean2CoreObj_box.cpp").read_text(encoding="utf-8")
        emit = re.search(
            r"(?ms)OpenVPNBean::BuildCoreObjSingBox\(\)(.*?)"
            r"\n    \}\n\} // namespace",
            box,
        )
        self.assertIsNotNone(emit, "OpenVPNBean::BuildCoreObjSingBox must exist")
        body = emit.group(1)
        for fragment in (
            '"type", "openvpn-client"',
            'endpoint["servers"] = servers',
            'endpoint["tls"] = tls',
            'endpoint["data_ciphers"]',
            'endpoint["data_ciphers_fallback"]',
            'endpoint["handshake_window"] = "120s"',
            'tls["certificate"]',
            'tls["client_certificate"]',
            'tls["client_key"]',
            'tls["control_wrap"]',
        ):
            self.assertIn(fragment, body, f"mapper must emit {fragment}")
        self.assertNotIn('endpoint["cipher"]', body)
        # Inline content wins over the path: sing-box rejects a
        # material with both set, so the mapper must emit exactly one
        # of each inline/path pair.
        self.assertIn("material path and content are both set", body)

    def test_openvpn_endpoint_sample_has_no_real_credentials(self) -> None:
        # The sample's PEM bodies are freshly generated dummy markers,
        # never the real .ovpn file's blocks (which must never be
        # copied into the repo, tests, or reports).
        sample = (ROOT / "test" / "openvpn-endpoint-sample.json").read_text(
            encoding="utf-8"
        )
        for marker in (
            "DUMMY-CA-CERTIFICATE-DO-NOT-USE",
            "DUMMY-CLIENT-CERTIFICATE-DO-NOT-USE",
            "DUMMY-CLIENT-PRIVATE-KEY-DO-NOT-USE",
        ):
            self.assertIn(marker, sample)
        # No real PEM body: a real base64 body is a long run of
        # base64 characters, never the word DUMMY.
        for line in sample.splitlines():
            if "BEGIN" in line or "END" in line or "DUMMY" in line:
                continue
            self.assertNotRegex(
                line, r"[A-Za-z0-9+/]{40,}={0,2}", "sample must not contain real PEM data"
            )

    def test_openvpn_ovpn_import(self) -> None:
        # The .ovpn parser must handle the VPNGate directives, reject
        # static-key/tap files with a clear reason, and never fail the
        # whole import on one unknown line.
        link2bean = (ROOT / "fmt" / "Link2Bean.cpp").read_text(encoding="utf-8")
        parse = re.search(
            r"(?ms)OpenVPNBean::TryParseOvpnText\(.*?\n    \}",
            link2bean,
        )
        self.assertIsNotNone(parse, "OpenVPNBean::TryParseOvpnText must exist")
        body = parse.group(0)
        for fragment in (
            '"remote"',
            '"proto"',
            '"data-ciphers"',
            '"cipher"',
            '"auth-user-pass"',
            '"tls-auth"',
            '"tls-crypt"',
            '"redirect-gateway"',
            '"route-nopull"',
            '"key-direction"',
            '"verify-x509-name"',
            '"remote-cert-tls"',
            "Static-key OpenVPN profiles are not supported",
            "TAP (layer 2) OpenVPN profiles are not supported",
            "No 'remote' line found",
            "Unknown directive",
        ):
            self.assertIn(fragment, body, f"parser must handle {fragment}")

        detector = re.search(
            r"(?ms)OpenVPNBean::LooksLikeOvpnText\(.*?\n    \}",
            link2bean,
        )
        self.assertIsNotNone(detector, "OpenVPNBean::LooksLikeOvpnText must exist")
        self.assertIn('"<ca>"', detector.group(0))

        # Import wiring: paste path + file menu action.
        updater = (ROOT / "sub" / "GroupUpdater.cpp").read_text(encoding="utf-8")
        self.assertIn("LooksLikeOvpnText", updater)
        self.assertIn("TryParseOvpnText", updater)
        self.assertIn('NewProxyEntity("openvpn")', updater)

        ui = (ROOT / "ui" / "mainwindow.ui").read_text(encoding="utf-8")
        self.assertIn("menu_add_from_ovpn_file", ui)
        mainwindow = (ROOT / "ui" / "mainwindow.cpp").read_text(encoding="utf-8")
        self.assertIn("on_menu_add_from_ovpn_file_triggered", mainwindow)
        self.assertIn("getOpenFileName", mainwindow)
        self.assertIn("*.ovpn", mainwindow)

    def test_openvpn_config_builder_endpoints(self) -> None:
        # Endpoints share the outbound tag namespace and are emitted
        # under top-level `endpoints`; chain detours must land on the
        # endpoint object when the past profile is one.
        header = (ROOT / "db" / "ConfigBuilder.hpp").read_text(encoding="utf-8")
        self.assertIn("QJsonArray endpoints;", header)
        self.assertIn("share the outbound tag namespace", header)

        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(encoding="utf-8")
        for fragment in (
            'coreConfig.insert("endpoints", status->endpoints)',
            "status->endpoints += endpoint",
            "pastIsEndpoint",
            "status->endpoints.last()",
            "isEndpoint = !endpoint.isEmpty()",
            "coreR.endpoint.isEmpty()",
        ):
            self.assertIn(fragment, builder, f"ConfigBuilder must handle {fragment}")

        # The endpoint result slot exists on the shared build result.
        abstract = (ROOT / "fmt" / "AbstractBean.hpp").read_text(encoding="utf-8")
        self.assertIn("QJsonObject endpoint;", abstract)

    def test_openvpn_chain_socks_gateway(self) -> None:
        # Chained OpenVPN (Jana's SOCKS-gateway design): an endpoint
        # cannot be dialed like an outbound, so when a preceding hop
        # must go through the tunnel the core also brings up a local
        # SOCKS5 gateway into it — a socks inbound on 127.0.0.1:<port>
        # + a route rule to the endpoint tag + a socks outbound at the
        # same port that the preceding hop detours through. Pure
        # sing-box primitives; the port is allocated per config, never
        # persisted in the bean or shown in the editor.
        header = (ROOT / "db" / "ConfigBuilder.hpp").read_text(encoding="utf-8")
        self.assertIn("QList<int> usedLocalPorts;", header)

        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(encoding="utf-8")
        # Port allocation: MkPort() asks the OS for a free port, but
        # sequential calls can hand back a port a previous call just
        # released — so allocations are recorded and re-rolled on a
        # duplicate, including the external-core mapping/socks ports.
        alloc = re.search(
            r"(?ms)int AllocLocalPort\(.*?\n    \}",
            builder,
        )
        self.assertIsNotNone(alloc, "AllocLocalPort must exist")
        alloc_body = alloc.group(0)
        self.assertIn("MkPort()", alloc_body)
        self.assertIn("usedLocalPorts.contains(port)", alloc_body)
        self.assertIn("usedLocalPorts += port", alloc_body)
        self.assertIn("status->usedLocalPorts += ext_mapping_port;", builder)
        self.assertIn("status->usedLocalPorts += ext_socks_port;", builder)

        # The gateway is created only for an endpoint hop at index >
        # 0 (a preceding hop detours through it). Standalone endpoint
        # profiles, the outermost hop (index 0), and route targets
        # (single-ent builds) get no extra listener. The check is the
        # bean-level MapsToEndpoint() (OpenVPN and WireGuard), not a
        # hardcoded type string — so both endpoint types share the
        # gateway path and no new type can silently miss it.
        self.assertIn('index > 0 && ent->bean->MapsToEndpoint()', builder)
        self.assertEqual(
            builder.count('index > 0 && ent->bean->MapsToEndpoint()'),
            2,
            "both the next-hop tag and the gateway creation must use MapsToEndpoint()",
        )
        self.assertNotIn('ent->type == "openvpn"', builder)
        abstract = (ROOT / "fmt" / "AbstractBean.hpp").read_text(encoding="utf-8")
        self.assertIn("virtual bool MapsToEndpoint() const { return false; };", abstract)
        openvpn_bean = (ROOT / "fmt" / "OpenVPNBean.hpp").read_text(encoding="utf-8")
        self.assertIn("bool MapsToEndpoint() const override { return true; };", openvpn_bean)
        for fragment in (
            'tagOut + "-gw-in"',
            'tagOut + "-gw"',
            '{"type", "socks"}',
            '{"listen", "127.0.0.1"}',
            '{"inbound", QJsonArray{gwInTag}}',
            '{"outbound", tagOut}',
            '{"server", "127.0.0.1"}',
            "ignoreConnTag << gwTag",
        ):
            self.assertIn(fragment, builder, f"gateway wiring must contain {fragment}")

        # The preceding hop detours to the gateway tag, not the
        # endpoint tag — in both the plain-detour branch and the
        # external-mapping branch.
        self.assertIn('nextHopTag = tagOut + "-gw"', builder)
        self.assertIn('replaced["detour"] = nextHopTag', builder)
        self.assertIn('{"outbound", nextHopTag}', builder)
        # The gateway objects are appended AFTER the past-detour block
        # (which edits outbounds.last()/endpoints.last() — the past
        # hop's object), and before this hop's own object is emitted.
        self.assertLess(
            builder.index('replaced["detour"] = nextHopTag'),
            builder.index('tagOut + "-gw-in"'),
            "gateway must be created after the past-detour block",
        )

    def test_wireguard_bean_registered(self) -> None:
        # Phase A (WireGuard core): the bean must be reachable from
        # every wiring point, or the type silently becomes an invalid
        # bean. Mirrors test_openvpn_bean_registered.
        database = (ROOT / "db" / "Database.cpp").read_text(encoding="utf-8")
        self.assertIn('type == "wireguard"', database)
        self.assertIn("new WaslaGui_fmt::WireGuardBean()", database)

        proxy_entity = (ROOT / "db" / "ProxyEntity.hpp").read_text(encoding="utf-8")
        self.assertIn("class WireGuardBean;", proxy_entity)
        self.assertIn("WireGuardBean() const", proxy_entity)

        includes = (ROOT / "fmt" / "includes.h").read_text(encoding="utf-8")
        self.assertIn('#include "WireGuardBean.hpp"', includes)

        bean = (ROOT / "fmt" / "WireGuardBean.hpp").read_text(encoding="utf-8")
        self.assertIn('QString DisplayType() override { return "WireGuard"; };', bean)
        self.assertIn("bool MapsToEndpoint() const override { return true; };", bean)
        # Default port 51820, not the AbstractBean default (1080).
        self.assertIn("serverPort = 51820;", bean)
        for field in (
            '"private_key", &private_key',
            '"addresses", &addresses',
            '"dns", &dns',
            '"mtu", &mtu',
            '"public_key", &public_key',
            '"preshared_key", &preshared_key',
            '"allowed_ips", &allowed_ips',
            '"persistent_keepalive", &persistent_keepalive',
            '"reserved_base64", &reserved_base64',
            '"warp_license_key", &warp_license_key',
            '"warp_device_id", &warp_device_id',
            '"warp_token", &warp_token',
            '"warp_account_type", &warp_account_type',
        ):
            self.assertIn(field, bean, f"bean must register {field}")
        # Defaults: wgcf MTU 1280, full-tunnel allowed IPs, keepalive 25.
        self.assertIn("int mtu = 1280;", bean)
        self.assertIn('QString allowed_ips = "0.0.0.0/0, ::/0";', bean)
        self.assertIn("int persistent_keepalive = 25;", bean)

    def test_wireguard_editor_dialog(self) -> None:
        # Phase A (WireGuard editor): the profile opens in its own
        # editor (PR #30 SSH-editor style: collapsible sections,
        # only relevant fields shown), the type is offered when
        # creating a profile, and onStart/onEnd map every bean field
        # — so an imported profile round-trips through the editor
        # unchanged. Mirrors test_openvpn_editor_dialog.
        for name in (
            "edit_wireguard.h",
            "edit_wireguard.cpp",
            "edit_wireguard.ui",
        ):
            self.assertTrue(
                (ROOT / "ui" / "edit" / name).is_file(), f"ui/edit/{name} must exist"
            )
        self.assertIn("ui/edit/edit_wireguard.h", self.cmake)
        self.assertIn("ui/edit/edit_wireguard.cpp", self.cmake)
        self.assertIn("ui/edit/edit_wireguard.ui", self.cmake)

        dialog = (ROOT / "ui" / "edit" / "dialog_edit_profile.cpp").read_text(
            encoding="utf-8"
        )
        self.assertIn('#include "ui/edit/edit_wireguard.h"', dialog)
        self.assertIn('LOAD_TYPE("wireguard")', dialog)
        self.assertIn('type == "wireguard"', dialog)
        self.assertIn("new EditWireGuard(this)", dialog)

        ui = (ROOT / "ui" / "edit" / "edit_wireguard.ui").read_text(encoding="utf-8")
        for widget in (
            "interface_section_toggle",
            "interface_section",
            "private_key",
            "generate_key_button",
            "addresses",
            "dns",
            "mtu",
            "peer_section_toggle",
            "peer_section",
            "public_key",
            "peer_endpoint_host",
            "peer_endpoint_port",
            "allowed_ips",
            "persistent_keepalive",
            "preshared_key",
            "reserved_base64",
            "warp_section_toggle",
            "warp_section",
            "warp_status",
            "warp_license_key",
            "warp_register_button",
            "warp_tos_link",
            "import_conf_button",
        ):
            self.assertIn(f'name="{widget}"', ui, f"edit_wireguard.ui must have {widget}")
        self.assertIn("Not registered", ui)
        # WARP section (Phase B): the Register button is ENABLED and
        # wired to `wasla_core warp-register`; the ToS link sits next
        # to it (registration sends a tos timestamp, and Wasla must
        # not present itself as affiliated with Cloudflare).
        self.assertIn("Register with Cloudflare", ui)
        self.assertIn("https://www.cloudflare.com/application/terms/", ui)
        self.assertIn("not affiliated with or endorsed by Cloudflare", ui)
        self.assertNotIn("WARP registration arrives in the next step", ui)
        self.assertNotIn("In-app WARP registration is not ready yet", ui)
        # The disabled-Phase-A button must not survive: no
        # enabled=false on the register button.
        reg_btn = ui.index('name="warp_register_button"')
        reg_segment = ui[reg_btn : reg_btn + 600]
        self.assertNotIn("<bool>false</bool>", reg_segment)
        # All three sections start collapsed: the dialog must not be
        # too tall (Jana's explicit constraint on the approved mockup).
        for section in ("interface_section", "peer_section", "warp_section"):
            toggle = ui.index(f'name="{section}_toggle"')
            body = ui.index(f'name="{section}"')
            self.assertLess(toggle, body)
            segment = ui[toggle:body]
            self.assertIn("<bool>false</bool>", segment, f"{section} must start collapsed")

        edit = (ROOT / "ui" / "edit" / "edit_wireguard.cpp").read_text(encoding="utf-8")
        self.assertIn("ent->WireGuardBean()", edit)
        for fragment in (
            "bean->private_key",
            "bean->addresses",
            "bean->dns",
            "bean->mtu",
            "bean->public_key",
            "bean->serverAddress",
            "bean->serverPort",
            "bean->allowed_ips",
            "bean->persistent_keepalive",
            "bean->preshared_key",
            "bean->reserved_base64",
            "bean->warp_license_key",
            "bean->warp_device_id",
            "bean->warp_token",
            "bean->warp_account_type",
        ):
            self.assertIn(fragment, edit, f"editor must map {fragment}")
        # WARP registration wiring (Phase B): the Register button runs
        # `wasla_core warp-register` via QProcess and fills the bean
        # from its stdout JSON; failures show the core's stderr.
        for fragment in (
            "warp_register_button",
            "runWarpRegister",
            "onWarpRegisterFinished",
            "warp-register",
            "QProcess",
            "readAllStandardError",
            "refreshWarpStatus",
            "Registered",
        ):
            self.assertIn(fragment, edit, f"editor must wire registration: {fragment}")
        # The core binary path matches mainwindow's (applicationDirPath
        # + "/wasla_core").
        self.assertIn('applicationDirPath() + "/wasla_core"', edit)
        # Section toggles resize the dialog to its content (EditSSH
        # idiom: QMetaObject::invokeMethod(dlg, "resizeToContent")).
        self.assertIn('"resizeToContent"', edit)
        self.assertIn("QMetaObject::invokeMethod(dlg, \"resizeToContent\", Qt::DirectConnection)", edit)
        # The .conf import button parses via TryParseWgText and
        # refills the fields.
        self.assertIn("TryParseWgText", edit)
        self.assertIn("import_conf_button", edit)
        # The Generate button makes a fresh 32-byte base64 key.
        self.assertIn("QByteArray bytes(32, 0)", edit)
        self.assertIn("toBase64()", edit)

        # Chain UI: the chain editor only excludes chains themselves,
        # so a WireGuard profile can already be picked as a member —
        # the select-mode picker has no type filter either.
        chain = (ROOT / "ui" / "edit" / "edit_chain.cpp").read_text(encoding="utf-8")
        self.assertIn('_ent->type != "chain"', chain)
        self.assertNotIn("wireguard", chain)

    def test_wireguard_endpoint_mapping(self) -> None:
        # The bean must map to exactly the sing-box wireguard
        # endpoint shape (DESIGN.md §5): type wireguard, system
        # false, mtu, address list, private_key, one peer with
        # address/port/public_key/allowed_ips/keepalive/reserved/
        # pre_shared_key. DNS and the WARP license key are stored
        # only and must never be emitted.
        box = (ROOT / "fmt" / "Bean2CoreObj_box.cpp").read_text(encoding="utf-8")
        emit = re.search(
            r"(?ms)WireGuardBean::BuildCoreObjSingBox\(\)(.*?)" r"\n    \}\n\} // namespace",
            box,
        )
        self.assertIsNotNone(emit, "WireGuardBean::BuildCoreObjSingBox must exist")
        body = emit.group(1)
        for fragment in (
            '"type", "wireguard"',
            '{"system", false}',
            'endpoint["mtu"]',
            'endpoint["address"] = address',
            '{"private_key", private_key.trimmed()}',
            'endpoint["peers"]',
            'peer["allowed_ips"]',
            'peer["persistent_keepalive_interval"]',
            'peer["reserved"]',
            'peer["pre_shared_key"]',
        ):
            self.assertIn(fragment, body, f"mapper must emit {fragment}")
        # Validation: empty keys, bad port, invalid reserved.
        for fragment in (
            "WireGuard private key is empty",
            "WireGuard peer public key is empty",
            "WireGuard server address is empty",
            "WireGuard server port is invalid",
            "WireGuard reserved value is invalid",
        ):
            self.assertIn(fragment, body, f"mapper must validate: {fragment}")
        # Reserved must decode to exactly 3 bytes (WARP client_id).
        self.assertIn("bytes.size() != 3", body)
        # DNS / license key are stored only, never emitted.
        self.assertNotIn('endpoint["dns"]', body)
        self.assertNotIn('endpoint["warp_license_key"]', body)
        self.assertNotIn('"warp_license_key"', body)

    def test_wireguard_peer_domain_resolved_to_literal_ip(self) -> None:
        # Peer-DNS fix (2026-12-11, Jana: domain peer fails, literal
        # IP works — the core's runtime ResolvePeer via DoH doh.pub
        # fails on her network): a WireGuard domain peer must be
        # resolved at config-build time with the SYSTEM resolver and
        # emitted as a literal IP, IPv4-preferred, with the domain
        # kept stored in the profile and used as fallback when
        # resolution fails. The dns-direct rule must follow the
        # emitted address, not the stored domain.
        utils_hpp = (ROOT / "main" / "WaslaGui_Utils.hpp").read_text(encoding="utf-8")
        self.assertIn(
            "QString ResolveDomainPreferIPv4(const QString &host, int timeoutMs = 3000);",
            utils_hpp,
        )
        utils = (ROOT / "main" / "WaslaGui_Utils.cpp").read_text(encoding="utf-8")
        helper = re.search(
            r"(?ms)QString ResolveDomainPreferIPv4\(const QString &host, int timeoutMs\) \{(.*?)\n\}",
            utils,
        )
        self.assertIsNotNone(helper, "ResolveDomainPreferIPv4 must be defined")
        helper_body = helper.group(1)
        # System resolver (not the core's DoH lookup).
        self.assertIn("QHostInfo::fromName(host)", helper_body)
        # IPv4 preferred over IPv6.
        self.assertIn("QAbstractSocket::IPv4Protocol", helper_body)
        self.assertIn("QAbstractSocket::IPv6Protocol", helper_body)
        self.assertLess(
            helper_body.index("QAbstractSocket::IPv4Protocol"),
            helper_body.index("QAbstractSocket::IPv6Protocol"),
            "IPv4 must be preferred over IPv6",
        )
        self.assertIn("!v4.isEmpty() ? v4 : v6", helper_body)
        # Bounded wait: never blocks the caller longer than the timeout.
        self.assertIn("wait_for", helper_body)
        # Fallback to the domain on timeout/failure; IPs pass through.
        self.assertIn("IsIpAddress(host)", helper_body)
        self.assertIn("return host", helper_body)

        box = (ROOT / "fmt" / "Bean2CoreObj_box.cpp").read_text(encoding="utf-8")
        emit = re.search(
            r"(?ms)WireGuardBean::BuildCoreObjSingBox\(\)(.*?)" r"\n    \}\n\} // namespace",
            box,
        )
        self.assertIsNotNone(emit, "WireGuardBean::BuildCoreObjSingBox must exist")
        body = emit.group(1)
        self.assertIn(
            '{"address", ResolveDomainPreferIPv4(serverAddress.trimmed())}',
            body,
            "peer address must be resolved at build time",
        )
        self.assertNotIn("serverAddress =", body, "stored domain must never be overwritten")

        # The dns-direct rule follows the emitted peer address.
        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(encoding="utf-8")
        self.assertIn("effectiveServerAddress", builder)
        self.assertIn('endpoint.value("peers").toArray()', builder)
        self.assertIn(
            'status->domainListDNSDirect += "full:" + effectiveServerAddress;',
            builder,
        )
        # No hardcoded type string here: the chain-validation test
        # forbids ent->type checks in this file.
        self.assertNotIn('ent->type == "wireguard"', builder)

    def test_endpoint_peers_read_must_not_mutate(self) -> None:
        # v2.0.11 regression (2026-12-11): the dns-direct block read
        # the emitted endpoint's peers with the non-const
        # `endpoint["peers"]`, and QJsonObject::operator[] INSERTS a
        # null "peers" key into objects that don't have one. Every
        # non-WireGuard endpoint (OpenVPN) was therefore emitted
        # with `"peers": null`, and sing-box's strict decoder
        # rejected every start config containing one with
        # `endpoints[0].peers: json: unknown field "peers"` — no
        # profile could start at all. The read must use the const
        # accessor value(), which never inserts. The WireGuard
        # emission itself (fmt/Bean2CoreObj_box.cpp) still writes
        # `endpoint["peers"] = ...` — that is a deliberate write in
        # a different file and is out of scope here.
        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(encoding="utf-8")
        self.assertNotIn(
            'endpoint["peers"]',
            builder,
            "reading endpoint peers with operator[] inserts a null "
            '"peers" key into non-WireGuard endpoints',
        )
        self.assertIn(
            'endpoint.value("peers").toArray()',
            builder,
            "the peers read must use the const value() accessor",
        )
        # The dns-direct rule still keys on the emitted peers array.
        self.assertIn("effectiveServerAddress", builder)
        self.assertIn('peers[0].toObject()["address"]', builder)

    def test_wireguard_endpoint_json_shape(self) -> None:
        # The wgcf-style config (PrivateKey, v4+v6 addresses, DNS,
        # MTU 1280, peer public key, engage endpoint :2408, full
        # AllowedIPs, keepalive 25, 3-byte reserved) must map to
        # exactly this wireguard endpoint object. The peer address
        # is the literal IPv4 the mapper emits: the domain is
        # resolved at build time (peer-DNS fix, 2026-12-11), so the
        # sample pins the post-fix shape, not the domain.
        import json

        sample = json.loads(
            (ROOT / "test" / "wireguard-endpoint-sample.json").read_text(
                encoding="utf-8"
            )
        )
        endpoints = sample["endpoints"]
        self.assertEqual(len(endpoints), 1)
        endpoint = endpoints[0]
        self.assertEqual(
            endpoint,
            {
                "type": "wireguard",
                "tag": "proxy",
                "system": False,
                "mtu": 1280,
                "address": ["172.16.0.2/32", "2606:4700:110:8f81::2/128"],
                "private_key": "ffdTjAfoq9WBtKx5+cxikP0y1bskGaml0fsdYR3Wnsg=",
                "peers": [
                    {
                        "address": "162.159.192.1",
                        "port": 2408,
                        "public_key": "xxdd/cZKm5WkloqxSuQCNAkPryipez+qVMFyosy+YwU=",
                        "allowed_ips": ["0.0.0.0/0", "::/0"],
                        "persistent_keepalive_interval": 25,
                        "reserved": [1, 2, 3],
                        "pre_shared_key": "USYPBZC3B92DQI3SbNDxWXYSjPZn4EzXvlyalNMSfcc=",
                    }
                ],
            },
        )
        # No DNS: sing-box has no DNS field on the endpoint. No
        # license key: stored only, never emitted.
        self.assertNotIn("dns", endpoint)
        self.assertNotIn("warp_license_key", endpoint)
        # The endpoint is the default route target.
        self.assertEqual(sample["route"]["final"], "proxy")

    def test_wireguard_endpoint_sample_has_no_real_credentials(self) -> None:
        # The sample's keys are fresh random bytes generated for this
        # test file only — never registered anywhere, never a real
        # device key. They are pinned here by value so a real key can
        # never slip in unnoticed.
        sample = (ROOT / "test" / "wireguard-endpoint-sample.json").read_text(
            encoding="utf-8"
        )
        for key in (
            "ffdTjAfoq9WBtKx5+cxikP0y1bskGaml0fsdYR3Wnsg=",
            "xxdd/cZKm5WkloqxSuQCNAkPryipez+qVMFyosy+YwU=",
            "USYPBZC3B92DQI3SbNDxWXYSjPZn4EzXvlyalNMSfcc=",
        ):
            self.assertIn(key, sample)

    def test_wireguard_warp_registration(self) -> None:
        # Phase B (in-app WARP registration): the warpx client, the
        # `warp-register` CLI subcommand, the runtime params, and the
        # GUI wiring — all pinned here so a later refactor cannot
        # silently drop the registration path.
        root = ROOT / "go" / "cmd" / "wasla_core"
        self.assertTrue((root / "warpx" / "client.go").is_file())
        self.assertTrue((root / "warpx" / "params.go").is_file())
        self.assertTrue((root / "warpx" / "params.json").is_file())
        self.assertTrue((root / "warpx" / "client_test.go").is_file())
        self.assertTrue((root / "warp_register.go").is_file())

        client = (root / "warpx" / "client.go").read_text(encoding="utf-8")
        for fragment in (
            # Local keypair, uTLS Android hello, TLS 1.2 only.
            "GenerateKeypair",
            "curve25519",
            "HelloCustom",
            "warpClientHelloSpec",
            "VersionTLS12",
            # The three calls (+ delete).
            "Register(",
            "Refresh(",
            "BindLicense(",
            "DeleteDevice(",
            # v2 register body: no warp_enabled / type.
            '"tunnel_type"',
            '"key_type"',
            # Response mapping incl. client_id -> Reserved.
            "ReservedBytes",
            "ResolveEndpoint",
            "AddressPrefixes",
            # 429 guidance, not a generic failure.
            "registrationFailedGuidance",
            "try importing a wgcf profile instead",
        ):
            self.assertIn(fragment, client, f"warpx client must have {fragment}")
        # The v2 body must not send a `warp_enabled` / `type` field —
        # check the request struct only (the words appear in the
        # explanatory comment above it).
        req = client[client.index("type registerRequest struct") :]
        req = req[: req.index("}")]
        self.assertNotIn("warp_enabled", req)
        self.assertNotIn('"type"', req)

        # Params: embedded defaults exist, override lookup is
        # documented, and the values match wgcf main (re-verified
        # 2026-12-06).
        import json

        params = json.loads((root / "warpx" / "params.json").read_text(encoding="utf-8"))
        self.assertEqual(params["api_version"], "v0a5641")
        self.assertEqual(params["base_url"], "https://api.cloudflareclient.com")
        self.assertEqual(params["user_agent"], "1.1.1.1/6.38.9-5641 (Android 16.0.0)")
        self.assertEqual(params["cf_client_version"], "a-6.38.9-5641")
        self.assertEqual(params["tls_spec_name"], "warp-android")
        params_go = (root / "warpx" / "params.go").read_text(encoding="utf-8")
        for fragment in (
            "LoadParams",
            "warp-params.json",
            "os.Executable",
            "UserConfigDir",
            "go:embed",
        ):
            self.assertIn(fragment, params_go, f"params must have {fragment}")
        # Fake-server-only tests (never the live service).
        tests = (root / "warpx" / "client_test.go").read_text(encoding="utf-8")
        for fragment in (
            "httptest.NewServer",
            "fakeDeviceJSON",
            "TestRegisterRequestShape",
            "TestRegisterResponseParsing",
            "TestRegisterRateLimited",
            "TestBindLicenseAndRefreshAndDelete",
            "TestParamsOverrideLoading",
            "TestWarpClientHelloSpec",
        ):
            self.assertIn(fragment, tests, f"warpx tests must cover {fragment}")
        # Fake-server-only tests: the tests must never call the live
        # service (no live base URL anywhere in the test file — the
        # client always points at the httptest server URL).
        self.assertIn("srv.URL", tests)
        self.assertNotIn("https://api.cloudflareclient.com", tests)

        # CLI subcommand: dispatch + usage + stdout-only JSON.
        main_go = (root / "main.go").read_text(encoding="utf-8")
        self.assertIn('"warp-register"', main_go)
        self.assertIn("warpRegisterCLI(os.Args[2:])", main_go)
        self.assertIn("warp-register [--license-key <key>] [--params <path>] [--model <model>]", main_go)
        cli = (root / "warp_register.go").read_text(encoding="utf-8")
        for fragment in (
            '"license-key"',
            '"params"',
            '"model"',
            '"device_id"',
            '"endpoint_host"',
            '"client_id"',
            '"private_key"',
            "BindLicense",
            "ResolveEndpoint",
        ):
            self.assertIn(fragment, cli, f"warp-register CLI must have {fragment}")

        # Bean: the registration state fields are stored, never
        # emitted (the endpoint mapper must not gain warp_* fields).
        box = (ROOT / "fmt" / "Bean2CoreObj_box.cpp").read_text(encoding="utf-8")
        self.assertNotIn("warp_device_id", box)
        self.assertNotIn("warp_token", box)
        self.assertNotIn("warp_account_type", box)

    def test_wireguard_wg_import(self) -> None:
        # The .conf parser must handle the standard [Interface]/[Peer]
        # keys, warn (never hard-fail) on unknown keys, and reject
        # only text that cannot be a WireGuard profile at all.
        link2bean = (ROOT / "fmt" / "Link2Bean.cpp").read_text(encoding="utf-8")
        parse = re.search(
            r"(?ms)WireGuardBean::TryParseWgText\(.*?\n    \}",
            link2bean,
        )
        self.assertIsNotNone(parse, "WireGuardBean::TryParseWgText must exist")
        body = parse.group(0)
        for fragment in (
            '"PrivateKey"',
            '"Address"',
            '"DNS"',
            '"MTU"',
            '"PublicKey"',
            '"AllowedIPs"',
            '"Endpoint"',
            '"PersistentKeepalive"',
            '"PresharedKey"',
            '"Reserved"',
            "[Interface]",
            "[Peer]",
            "No PrivateKey and no [Peer] section found",
            "Unknown key",
        ):
            self.assertIn(fragment, body, f"parser must handle {fragment}")

        detector = re.search(
            r"(?ms)WireGuardBean::LooksLikeWgText\(.*?\n    \}",
            link2bean,
        )
        self.assertIsNotNone(detector, "WireGuardBean::LooksLikeWgText must exist")
        self.assertIn('"[Interface]"', detector.group(0))
        self.assertIn('"[Peer]"', detector.group(0))

        # Import wiring: paste path + file menu action.
        updater = (ROOT / "sub" / "GroupUpdater.cpp").read_text(encoding="utf-8")
        self.assertIn("LooksLikeWgText", updater)
        self.assertIn("TryParseWgText", updater)
        self.assertIn('NewProxyEntity("wireguard")', updater)

        ui = (ROOT / "ui" / "mainwindow.ui").read_text(encoding="utf-8")
        self.assertIn("menu_add_from_wg_file", ui)
        mainwindow = (ROOT / "ui" / "mainwindow.cpp").read_text(encoding="utf-8")
        self.assertIn("on_menu_add_from_wg_file_triggered", mainwindow)
        self.assertIn("getOpenFileName", mainwindow)
        self.assertIn("*.conf", mainwindow)

    def test_wireguard_chain_route(self) -> None:
        # Chain + route (Jana's requirement): a WireGuard profile is
        # a first-class chain member and route target via the same
        # endpoint path OpenVPN uses — no type-specific branches.
        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(encoding="utf-8")
        # Both endpoint decisions use the bean-level predicate.
        self.assertEqual(
            builder.count('index > 0 && ent->bean->MapsToEndpoint()'),
            2,
            "next-hop tag and gateway creation must both use MapsToEndpoint()",
        )
        # No hardcoded wireguard type check anywhere in the builder.
        self.assertNotIn('ent->type == "wireguard"', builder)
        # Host -> Profile routing is type-agnostic: BuildHostProfileRoutes
        # builds any profile (or chain) via BuildChainInternal under
        # route-<id> / route-<chainId>-<memberId>, rule at the head tag.
        self.assertIn("BuildHostProfileRoutes", builder)
        self.assertIn('"route-" + Int2String(profileId)', builder)
        self.assertIn('auto prefix = "route-" + Int2String(profileId);', builder)

        # The route picker offers every profile in the group (only
        # chains get special handling: eligible when a member exists).
        routes = (ROOT / "ui" / "dialog_manage_routes.cpp").read_text(encoding="utf-8")
        self.assertIn("eligibleHostRouteProfiles", routes)
        self.assertNotIn("wireguard", routes)
        self.assertNotIn("openvpn", routes)

        # The chain editor only excludes chains themselves.
        chain = (ROOT / "ui" / "edit" / "edit_chain.cpp").read_text(encoding="utf-8")
        self.assertIn('_ent->type != "chain"', chain)
        self.assertNotIn("wireguard", chain)

    def test_wireguard_chain_udp_detour_validation(self) -> None:
        # Chain validation (2026-12-06 WARP live failure, VERDICT.md
        # in wasla-warp-live): a WireGuard endpoint that is NOT the
        # innermost hop and detours through a TCP-only outbound (SSH,
        # HTTP proxy) is structurally impossible — WireGuard's
        # handshake is UDP-only and sing-box answers the detour's
        # ListenPacket with os.ErrInvalid ("invalid argument"), so
        # the core spins on that cryptic error forever. The same
        # applies to an OpenVPN endpoint with a UDP proto (the
        # default). BuildChainInternal must refuse such a chain with
        # a message that names the fix, instead of emitting it.
        # Route targets resolve through the same function, so the
        # guard covers them too.
        abstract = (ROOT / "fmt" / "AbstractBean.hpp").read_text(encoding="utf-8")
        self.assertIn("virtual bool NeedsUdpDetour() const { return false; };", abstract)
        self.assertIn("virtual bool SupportsUdpDetour() const { return true; };", abstract)

        # WireGuard always needs a UDP detour.
        wg_bean = (ROOT / "fmt" / "WireGuardBean.hpp").read_text(encoding="utf-8")
        self.assertIn("bool NeedsUdpDetour() const override { return true; };", wg_bean)

        # OpenVPN needs one only with a UDP network (the default —
        # sing-box defaults to udp when empty); a TCP proto dials
        # plain TCP through the detour and works (PR #34 proved
        # OpenVPN-over-VLESS), so it must NOT be refused.
        ovpn_bean = (ROOT / "fmt" / "OpenVPNBean.hpp").read_text(encoding="utf-8")
        ovpn_needs = re.search(
            r"(?ms)bool NeedsUdpDetour\(\) const override \{(.*?)\};",
            ovpn_bean,
        )
        self.assertIsNotNone(ovpn_needs, "OpenVPNBean must override NeedsUdpDetour")
        ovpn_body = ovpn_needs.group(1)
        self.assertIn('startsWith("udp")', ovpn_body)
        self.assertIn("isEmpty()", ovpn_body)
        self.assertNotIn("return true;", ovpn_body, "TCP OpenVPN must stay allowed")

        # TCP-only detour targets: the sing-box `ssh` and `http`
        # outbounds both answer ListenPacket with os.ErrInvalid.
        ssh_bean = (ROOT / "fmt" / "SSHBean.hpp").read_text(encoding="utf-8")
        self.assertIn("bool SupportsUdpDetour() const override { return false; };", ssh_bean)
        socks_http = (ROOT / "fmt" / "SocksHttpBean.hpp").read_text(encoding="utf-8")
        http_no_udp = re.search(
            r"(?ms)bool SupportsUdpDetour\(\) const override \{(.*?)\};",
            socks_http,
        )
        self.assertIsNotNone(http_no_udp, "SocksHttpBean must override SupportsUdpDetour")
        # Only the HTTP variant is TCP-only; SOCKS5 carries UDP via
        # UDP ASSOCIATE, so the override must key on type_HTTP.
        self.assertIn("type_HTTP", http_no_udp.group(1))

        builder = (ROOT / "db" / "ConfigBuilder.cpp").read_text(encoding="utf-8")
        # The guard lives in the chain-detour branch (past hop gets
        # `detour` to the next hop) and refuses BEFORE the detour is
        # written, with a message naming the hop and the fix.
        self.assertIn("pastBean->NeedsUdpDetour()", builder)
        self.assertIn("!ent->bean->SupportsUdpDetour()", builder)
        self.assertIn(
            '"%1 cannot go through %2 — it only supports TCP. Put %1 last in the chain."',
            builder,
        )
        self.assertLess(
            builder.index("pastBean->NeedsUdpDetour()"),
            builder.index('replaced["detour"] = nextHopTag'),
            "the guard must refuse before the detour is written",
        )
        # An endpoint next hop is reached through its SOCKS gateway
        # (UDP-capable), so [WARP -> OpenVPN] must stay allowed —
        # the guard must exempt it.
        self.assertIn("!ent->bean->MapsToEndpoint() && !ent->bean->SupportsUdpDetour()", builder)
        # Bean-level predicates, not hardcoded type strings: no new
        # endpoint type can silently miss the guard.
        self.assertNotIn('ent->type == "wireguard"', builder)
        self.assertNotIn('ent->type == "openvpn"', builder)

        # Route targets resolve through the same BuildChainInternal
        # and propagate its error, so a host -> profile row pointing
        # at such a chain is refused with the same message instead
        # of silently emitting a dead chain.
        routes_fn = re.search(
            r"(?ms)void BuildHostProfileRoutes\(.*?^    \}",
            builder,
        )
        self.assertIsNotNone(routes_fn, "BuildHostProfileRoutes must exist")
        routes_body = routes_fn.group(0)
        self.assertIn("BuildChainInternal(1, members, status, {}, prefix)", routes_body)
        self.assertIn("if (!status->result->error.isEmpty()) return;", routes_body)

    def test_wireguard_build_tag(self) -> None:
        # wasla_core must be built with with_wireguard: without it the
        # endpoint registry is a stub that fails at runtime. The tag
        # was already in the list (DESIGN.md §2.2) — pin it so it can
        # never be dropped silently.
        build_go = (ROOT / "libs" / "build_go.sh").read_text(encoding="utf-8")
        self.assertIn("with_wireguard", build_go)
        self.assertIn(
            "with_clash_api,with_gvisor,with_quic,with_wireguard,with_openvpn,with_utls",
            build_go,
        )

    def test_query_stats_returns_reset_delta(self) -> None:
        # Regression test (fix/traffic-stats-reset): the GUI's
        # TrafficLooper::update_stats adds the returned value to its
        # running total every tick, so it needs a per-interval DELTA.
        # sing-box's v2rayapi QueryStats returns the CUMULATIVE counter
        # unless Reset_ is set (then it Swap(0)s and returns the delta
        # since the last read). Without the reset, totals inflated
        # roughly quadratically with uptime (7.07 GiB up / 16.55 GiB
        # down after a morning of ordinary browsing).
        grpc_box = (ROOT / "go" / "cmd" / "wasla_core" / "grpc_box.go").read_text(
            encoding="utf-8"
        )
        request = re.search(
            r"(?ms)v2rayapi\.QueryStatsRequest\{(.*?)\}\)",
            grpc_box,
        )
        self.assertIsNotNone(
            request, "grpc_box.go must call v2rayapi QueryStats"
        )
        self.assertIn(
            "Reset_: true",
            request.group(1),
            "QueryStats must reset the counter so the GUI gets a delta",
        )


    def test_state_tray_icons(self) -> None:
        # The tray icon is one cat per state (Jana-approved set, one
        # cat in all three, derived from one base image):
        #   stopped    -> sad cat, cables far apart
        #   starting   -> cat holding the two plugs apart
        #   running    -> excited cat, plugs joined
        # The three PNGs must exist on disk, be listed in the qrc, and
        # be the icons the tray code loads; the window icon is the
        # main app icon (the connected cat), not a state icon.
        import struct

        tray = {
            "wasla-disconnected.png": "NONE",
            "wasla-connecting.png": "CONNECTING",
            "wasla-connected.png": "RUNNING",
        }
        png_magic = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        for name in tray:
            path = ROOT / "res" / "tray" / name
            self.assertTrue(path.is_file(), f"res/tray/{name} must exist")
            self.assertEqual(
                path.read_bytes()[:8],
                png_magic,
                f"res/tray/{name} must be a PNG",
            )

        # Tight crop: the tray panel scales the whole file, so loose
        # padding shrinks the cat (the 1600x1600 originals filled only
        # ~77-81% of their height). A row/column counts as content
        # when >3% of its pixels are opaque; the content span must
        # cover >=90% of each dimension.
        import zlib

        def _png_rows(path):
            data = path.read_bytes()
            width, height = struct.unpack(">II", data[16:24])
            self.assertEqual(data[24], 8, "expected 8-bit PNG")
            self.assertEqual(data[25], 6, "expected RGBA PNG")
            idat = bytearray()
            pos = 8
            while pos < len(data):
                length = struct.unpack(">I", data[pos : pos + 4])[0]
                typ = data[pos + 4 : pos + 8]
                if typ == b"IDAT":
                    idat += data[pos + 8 : pos + 8 + length]
                pos += 12 + length
            raw = zlib.decompress(bytes(idat))
            stride = width * 4
            rows = []
            prev = bytearray(stride)
            off = 0
            for _ in range(height):
                ftype = raw[off]
                off += 1
                row = bytearray(raw[off : off + stride])
                off += stride
                if ftype == 1:
                    for i in range(4, stride):
                        row[i] = (row[i] + row[i - 4]) & 0xFF
                elif ftype == 2:
                    for i in range(stride):
                        row[i] = (row[i] + prev[i]) & 0xFF
                elif ftype == 3:
                    for i in range(stride):
                        a = row[i - 4] if i >= 4 else 0
                        row[i] = (row[i] + ((a + prev[i]) // 2)) & 0xFF
                elif ftype == 4:
                    for i in range(stride):
                        a = row[i - 4] if i >= 4 else 0
                        b = prev[i]
                        c = prev[i - 4] if i >= 4 else 0
                        p = a + b - c
                        pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                        pr = (
                            a
                            if (pa <= pb and pa <= pc)
                            else (b if pb <= pc else c)
                        )
                        row[i] = (row[i] + pr) & 0xFF
                rows.append(bytes(row))
                prev = row
            return width, height, rows

        for name in tray:
            width, height, rows = _png_rows(ROOT / "res" / "tray" / name)
            thresh = int(0.03 * max(width, height))
            content_rows = [
                y
                for y, row in enumerate(rows)
                if sum(1 for x in range(width) if row[x * 4 + 3] > 10)
                > thresh
            ]
            content_cols = [
                x
                for x in range(width)
                if sum(1 for y in range(height) if rows[y][x * 4 + 3] > 10)
                > thresh
            ]
            row_fill = (content_rows[-1] - content_rows[0] + 1) / height
            col_fill = (content_cols[-1] - content_cols[0] + 1) / width
            self.assertGreaterEqual(
                row_fill,
                0.90,
                f"res/tray/{name} content must fill >=90% of height "
                f"(got {row_fill:.0%}) — crop it tight",
            )
            self.assertGreaterEqual(
                col_fill,
                0.90,
                f"res/tray/{name} content must fill >=90% of width "
                f"(got {col_fill:.0%}) — crop it tight",
            )

        qrc = (ROOT / "res" / "wasla.qrc").read_text(encoding="utf-8")
        for name in tray:
            self.assertIn(
                f'tray/{name}">tray/{name}',
                qrc,
                f"res/wasla.qrc must list res/tray/{name}",
            )

        icon_cpp = (ROOT / "ui" / "Icon.cpp").read_text(encoding="utf-8")
        for name, status in tray.items():
            self.assertIn(
                f"tray/{name}",
                icon_cpp,
                f"Icon.cpp must load tray/{name}",
            )
        self.assertIn("case TrayIconStatus::CONNECTING:", icon_cpp)
        self.assertIn("case TrayIconStatus::RUNNING:", icon_cpp)
        # No coloured badge is drawn over the app icon anymore.
        self.assertNotIn("QPainter", icon_cpp)
        self.assertNotIn("drawRoundedRect", icon_cpp)

        icon_hpp = (ROOT / "ui" / "Icon.hpp").read_text(encoding="utf-8")
        self.assertIn("CONNECTING,", icon_hpp)
        self.assertIn("GetAppIcon()", icon_hpp)
        self.assertNotIn("SYSTEM_PROXY", icon_hpp)
        self.assertNotIn("VPN,", icon_hpp)

        # The starting window (start request -> core confirms the
        # profile is up, or the start fails) drives CONNECTING.
        mainwindow_h = (ROOT / "ui" / "mainwindow.h").read_text(
            encoding="utf-8"
        )
        self.assertIn("bool starting = false;", mainwindow_h)
        mainwindow = (ROOT / "ui" / "mainwindow.cpp").read_text(
            encoding="utf-8"
        )
        self.assertIn("if (starting) {", mainwindow)
        self.assertIn("icon_status_new = Icon::CONNECTING;", mainwindow)
        self.assertIn(
            "QApplication::setWindowIcon(Icon::GetAppIcon())", mainwindow
        )
        grpc = (ROOT / "ui" / "mainwindow_grpc.cpp").read_text(
            encoding="utf-8"
        )
        self.assertIn("starting = true;", grpc)
        self.assertGreaterEqual(grpc.count("starting = false;"), 2)

        # The app icon is the connected cat; the Windows icon is a
        # multi-size ICO built from it (16/32/48/256, PNG entries).
        app_icon = ROOT / "res" / "public" / "wasla.png"
        self.assertTrue(app_icon.is_file())
        self.assertEqual(app_icon.read_bytes()[:8], png_magic)
        ico = (ROOT / "res" / "wasla.ico").read_bytes()
        reserved, icon_type, count = struct.unpack("<HHH", ico[:6])
        self.assertEqual(reserved, 0)
        self.assertEqual(icon_type, 1)
        self.assertEqual(count, 4, "wasla.ico must hold 16/32/48/256")
        sizes = set()
        for i in range(count):
            width, _h, _pal, _r, _planes, _bpp, size, offset = struct.unpack(
                "<BBBBHHII", ico[6 + 16 * i : 22 + 16 * i]
            )
            sizes.add(width or 256)
            self.assertEqual(
                ico[offset : offset + 8][:4],
                png_magic[:4],
                "each ICO entry must embed a PNG",
            )
        self.assertEqual(sizes, {16, 32, 48, 256})


if __name__ == "__main__":
    unittest.main()
