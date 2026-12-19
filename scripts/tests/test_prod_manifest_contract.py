from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "check-gitops.py"
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("prod_manifest_check_gitops", MODULE_PATH)
assert SPEC and SPEC.loader
check_gitops = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = check_gitops
SPEC.loader.exec_module(check_gitops)


def documents(text: str) -> list[dict[str, object]]:
    errors: list[str] = []
    loaded = check_gitops._load_documents(text, "test", errors)
    assert loaded is not None, errors
    return loaded


def alloy() -> list[dict[str, object]]:
    return documents(
        """apiVersion: apps/v1
kind: DaemonSet
metadata: {name: ssl-proxy-telemetry-alloy}
spec:
  template:
    spec:
      volumes:
        - {name: positions, emptyDir: {}}
"""
    )


def keycloak() -> list[dict[str, object]]:
    return documents(
        """apiVersion: apps/v1
kind: Deployment
metadata: {name: ssl-proxy-schema-migrator-keycloak}
spec:
  template:
    spec:
      initContainers:
        - name: pem-to-pkcs12
        - name: prepare-keycloak-home
        - name: bootstrap-admin-service
          env:
            - {name: KC_DB, value: postgres}
            - name: KC_DB_URL_HOST
              valueFrom: {configMapKeyRef: {name: ssl-proxy-prod-postgres-endpoint, key: POSTGRES_HOST}}
            - name: KC_DB_URL_PORT
              valueFrom: {configMapKeyRef: {name: ssl-proxy-prod-postgres-endpoint, key: POSTGRES_PORT}}
            - {name: KC_DB_USERNAME, value: keycloak_runtime}
            - {name: KC_DB_URL_PROPERTIES, value: "?currentSchema=keycloak&sslmode=verify-full&sslrootcert=/var/run/postgres-tls/ca.crt"}
          volumeMounts:
            - {name: postgres-ca, mountPath: /var/run/postgres-tls, readOnly: true}
      containers:
        - name: keycloak
          env:
            - {name: KC_DB, value: postgres}
            - name: KC_DB_URL_HOST
              valueFrom: {configMapKeyRef: {name: ssl-proxy-prod-postgres-endpoint, key: POSTGRES_HOST}}
            - name: KC_DB_URL_PORT
              valueFrom: {configMapKeyRef: {name: ssl-proxy-prod-postgres-endpoint, key: POSTGRES_PORT}}
            - {name: KC_DB_USERNAME, value: keycloak_runtime}
            - {name: KC_DB_URL_PROPERTIES, value: "?currentSchema=keycloak&sslmode=verify-full&sslrootcert=/var/run/postgres-tls/ca.crt"}
          volumeMounts:
            - {name: postgres-ca, mountPath: /var/run/postgres-tls, readOnly: true}
      volumes:
        - name: postgres-ca
          secret: {secretName: postgres-runtime-tls}
"""
    )


def pgbouncer() -> list[dict[str, object]]:
    return documents(
        """apiVersion: apps/v1
kind: Deployment
metadata: {name: postgres-pgbouncer}
spec:
  template:
    metadata:
      annotations: {ssl-proxy.io/pgbouncer-auth-reload-revision: "1"}
    spec:
      shareProcessNamespace: true
      initContainers:
        - name: render-pgbouncer-config
          image: busybox@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
          args:
            - POSTGRES_SSL_MODE verify-full POSTGRES_SSL_SERVER_NAME POSTGRES_HOST unix_socket_dir = /var/run/pgbouncer ignore_startup_parameters = extra_float_digits,search_path client_tls_sslmode = require client_tls_cert_file = /etc/pgbouncer/listener/tls.crt client_tls_key_file = /etc/pgbouncer/listener/tls.key
          env:
            - {name: POSTGRES_HOST, valueFrom: {configMapKeyRef: {name: ssl-proxy-prod-postgres-endpoint, key: POSTGRES_HOST}}}
            - {name: POSTGRES_PORT, valueFrom: {configMapKeyRef: {name: ssl-proxy-prod-postgres-endpoint, key: POSTGRES_PORT}}}
            - {name: POSTGRES_DATABASE, valueFrom: {configMapKeyRef: {name: ssl-proxy-prod-postgres-endpoint, key: POSTGRES_DATABASE}}}
            - {name: POSTGRES_SSL_MODE, valueFrom: {configMapKeyRef: {name: ssl-proxy-prod-postgres-endpoint, key: POSTGRES_SSL_MODE}}}
            - {name: POSTGRES_SSL_SERVER_NAME, valueFrom: {configMapKeyRef: {name: ssl-proxy-prod-postgres-endpoint, key: POSTGRES_SSL_SERVER_NAME}}}
      containers:
        - name: pgbouncer
          securityContext: {runAsNonRoot: true, runAsUser: 70, runAsGroup: 70}
        - name: auth-file-reloader
          args: ["sha256sum stable kill -HUP userlist.txt"]
          securityContext:
            runAsNonRoot: true
            runAsUser: 70
            runAsGroup: 70
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities: {drop: [ALL]}
          volumeMounts:
            - {name: users, mountPath: /etc/pgbouncer/users, readOnly: true}
      volumes:
        - {name: generated-config, emptyDir: {}}
        - {name: users, secret: {secretName: pgbouncer-runtime-users}}
        - {name: upstream-tls, secret: {secretName: postgres-runtime-tls}}
        - {name: listener-tls, secret: {secretName: pgbouncer-listener-tls}}
"""
    )


def octopus() -> list[dict[str, object]]:
    processors = ",".join(sorted(check_gitops.OCTOPUS_RUNTIME_PROCESSORS))
    return documents(
        """apiVersion: apps/v1
kind: Deployment
metadata: {name: ssl-proxy-java-coordinator}
spec:
  replicas: 1
  strategy: {type: Recreate}
  template:
    spec:
      containers:
        - name: java-coordinator
          env:
            - {name: POSTGRES_ENABLED, value: "true"}
            - {name: POSTGRES_SCHEMA_MANIFEST_SHA256, value: canonical-checksum}
            - {name: SYNC_REDPANDA_TOPIC_REPLICATION_FACTOR, value: "1"}
            - {name: OCTOPUS_PROCESSORS_ENABLED, value: "true"}
            - {name: OCTOPUS_CONSUMERS_ENABLED, value: "true"}
            - {name: OCTOPUS_ARCHIVE_ENABLED, value: "true"}
            - {name: MINIO_ENDPOINT, value: "http://ssl-proxy-minio-api.$(POD_NAMESPACE).svc.cluster.local:9000"}
            - {name: OCTOPUS_ENABLED_PROCESSORS, value: "__PROCESSORS__"}
            - {name: OCTOPUS_ENVIRONMENT, value: production}
""".replace("__PROCESSORS__", processors)
    )


def atheros() -> list[dict[str, object]]:
    return documents(
        """apiVersion: apps/v1
kind: Deployment
metadata: {name: ssl-proxy-atheros-search}
spec:
  template:
    spec:
      containers:
        - name: atheros-search
          env:
            - {name: ATHSEARCH_SCHEMA_MANIFEST_SHA256, value: canonical-checksum}
"""
    )


class ProductionManifestContractTest(unittest.TestCase):
    def bootstrap_container(self) -> dict:
        return documents(
            (ROOT / "cyber-stack/base/schema-migrator/bootstrap-job.yaml").read_text()
        )[0]["spec"]["template"]["spec"]["containers"][0]

    def test_bootstrap_client_matches_realm_and_callback_configuration(self) -> None:
        env = {entry["name"]: entry for entry in self.bootstrap_container()["env"]}
        platform_config = dict(
            next(
                doc for doc in documents(
                    (ROOT / "cyber-stack/base/platform-config/configmap.yaml").read_text()
                )
                if doc.get("metadata", {}).get("name") == "ssl-proxy-platform-config"
            ).get("data") or {}
        )
        identity_overrides = {
            "cyber-stack/matrix/prod/patches/schema-migrator-identity.yaml":
                "cyber-stack/matrix/prod/patches/identity-hostname.yaml",
            "cyber-stack/matrix/staging/patches/schema-migrator-identity.yaml":
                "cyber-stack/matrix/staging/patches/identity-hostname.yaml",
        }
        for path in (
            "cyber-stack/base/schema-migrator/configmaps.yaml",
            "cyber-stack/matrix/prod/patches/schema-migrator-identity.yaml",
            "cyber-stack/matrix/staging/patches/schema-migrator-identity.yaml",
        ):
            with self.subTest(path=path):
                realm_config = next(
                    doc for doc in documents((ROOT / path).read_text())
                    if "realm.json" in doc.get("data", {})
                )
                realm = json.loads(realm_config["data"]["realm.json"])
                client = next(
                    item for item in realm["clients"]
                    if item["clientId"] == env["CLIENT_ID"]["value"]
                )
                self.assertEqual(realm["realm"], env["REALM"]["value"])
                self.assertEqual(realm["loginTheme"], env["LOGIN_THEME"]["value"])
                self.assertIn(
                    env["ADMIN_ROLE"]["value"],
                    [role["name"] for role in realm["roles"]["client"][client["clientId"]]],
                )
                self.assertEqual([client["webOrigins"][0] + "/callback"], client["redirectUris"])
                origin_config = dict(platform_config)
                if path in identity_overrides:
                    origin_config.update(
                        dict(
                            next(
                                doc for doc in documents(
                                    (ROOT / identity_overrides[path]).read_text()
                                )
                                if doc.get("metadata", {}).get("name")
                                == "ssl-proxy-platform-config"
                            ).get("data") or {}
                        )
                    )
                for client_id, key in (
                    (env["CLIENT_ID"]["value"], "SCHEMA_MIGRATOR_CORS_ORIGIN"),
                    (env["SEARCH_CLIENT_ID"]["value"], "ATHEROS_SEARCH_CORS_ORIGIN"),
                ):
                    origin = origin_config[key]
                    realm_client = next(
                        item for item in realm["clients"]
                        if item["clientId"] == client_id
                    )
                    self.assertEqual([origin], realm_client["webOrigins"])
                    self.assertEqual([origin + "/callback"], realm_client["redirectUris"])
        for name in ("PUBLIC_ORIGIN", "UI_ORIGIN"):
            self.assertEqual(
                "SCHEMA_MIGRATOR_CORS_ORIGIN",
                env[name]["valueFrom"]["configMapKeyRef"]["key"],
            )
        self.assertEqual(
            "ATHEROS_SEARCH_CORS_ORIGIN",
            env["SEARCH_ORIGIN"]["valueFrom"]["configMapKeyRef"]["key"],
        )

    def run_bootstrap(self, scenario: str) -> tuple[subprocess.CompletedProcess, str]:
        script = self.bootstrap_container()["args"][0].replace(
            "KCADM=/opt/keycloak/bin/kcadm.sh", "KCADM=mock_kcadm"
        )
        mocks = r'''
timeout() { return 0; }
sleep() { echo "Unexpected retry" >&2; return 99; }
mock_kcadm() {
  printf '%s\n' "$*" >> "$CALL_LOG"
  case "$1 $2" in
    "config credentials") return 0 ;;
    "get clients")
      case "$SCENARIO" in
        missing) printf 'id\n' ;;
        api_failure) echo 'Admin API unavailable' >&2; return 23 ;;
        *) printf 'id\nclient-uuid\n' ;;
      esac ;;
    "get users") printf 'id\nuser-uuid\n' ;;
    "get users/user-uuid")
      case "$SCENARIO" in
        pending_action) printf '{"requiredActions": ["CONFIGURE_TOTP"]}\n' ;;
        *) printf '{"requiredActions": []}\n' ;;
      esac ;;
    "get users/user-uuid/role-mappings/clients/client-uuid") printf 'name\n' ;;
    "set-password --config")
      case "$*" in
        *"--new-password"*) return 97 ;;
        *"--username schema-admin"*) expected="$SCHEMA_ADMIN_PASSWORD" ;;
        *"--username search-admin"*) expected="$SEARCH_ADMIN_PASSWORD" ;;
        *"--username search-operator"*) expected="$SEARCH_OPERATOR_PASSWORD" ;;
        *"--username search-viewer"*) expected="$SEARCH_VIEWER_PASSWORD" ;;
        *) return 97 ;;
      esac
      [ "$KC_CLI_PASSWORD" = "$expected" ] || return 97 ;;
    "update clients/client-uuid") return 0 ;;
    "update realms/middleware") return 0 ;;
    "update users/user-uuid") return 0 ;;
    "add-roles --config") return 0 ;;
    *) echo 'Unexpected admin command' >&2; return 98 ;;
  esac
}
'''
        with tempfile.TemporaryDirectory() as directory:
            calls = Path(directory) / "calls"
            env = dict(os.environ, SCENARIO=scenario, CALL_LOG=str(calls))
            for entry in self.bootstrap_container()["env"]:
                env[entry["name"]] = entry.get("value", f"test-secret-{entry['name']}")
            env.update(PUBLIC_ORIGIN="https://migrator.example.internal",
                       UI_ORIGIN="https://migrator.example.internal",
                       SEARCH_ORIGIN="https://search.example.internal")
            result = subprocess.run(
                ["bash", "-ec", mocks + script], env=env, text=True,
                capture_output=True, timeout=5,
            )
            return result, calls.read_text()

    def test_bootstrap_existing_client_completes(self) -> None:
        result, calls = self.run_bootstrap("existing")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("bootstrap completed successfully", result.stdout)
        self.assertEqual(4, calls.count("set-password --config"))
        self.assertIn('redirectUris=["https://migrator.example.internal/callback"]', calls)
        self.assertIn("update realms/middleware --config", calls)
        self.assertIn("-s loginTheme=custom-login", calls)
        self.assertIn("--uusername search-admin --cclientid atheros-search-ui --rolename admin", calls)
        self.assertIn("--uusername search-operator --cclientid atheros-search-ui --rolename operator", calls)
        self.assertIn("--uusername search-viewer --cclientid atheros-search-ui --rolename viewer", calls)
        self.assertNotIn("test-secret", result.stdout + result.stderr)

    def test_bootstrap_configures_search_client_and_clears_required_actions(self) -> None:
        result, calls = self.run_bootstrap("existing")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('redirectUris=["https://search.example.internal/callback"]', calls)
        self.assertIn('webOrigins=["https://search.example.internal"]', calls)
        self.assertEqual(4, calls.count("-s requiredActions=[]"))
        self.assertNotIn("CONFIGURE_TOTP", calls)

    def test_bootstrap_fails_when_required_action_remains(self) -> None:
        result, calls = self.run_bootstrap("pending_action")
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("still has required actions pending", result.stderr)
        self.assertIn("failed during configuring Schema Migrator administrator", result.stderr)
        self.assertNotIn("add-roles", calls)

    def test_bootstrap_missing_client_fails_before_user_changes(self) -> None:
        result, calls = self.run_bootstrap("missing")
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("client schema-migrator-ui was not found", result.stderr)
        self.assertNotIn("set-password", calls)
        self.assertEqual(1, calls.count("get clients"))

    def test_bootstrap_client_api_error_is_not_hidden_by_csv_pipeline(self) -> None:
        result, calls = self.run_bootstrap("api_failure")
        self.assertEqual(23, result.returncode, result.stderr)
        self.assertIn("Admin API unavailable", result.stderr)
        self.assertIn("failed during resolving application client (exit 23)", result.stderr)
        self.assertNotIn("set-password", calls)

    def test_keycloak_bootstrap_probe_uses_tools_present_in_keycloak_image(self) -> None:
        rendered = documents(
            (ROOT / "cyber-stack/base/schema-migrator/bootstrap-job.yaml").read_text()
        )
        script = rendered[0]["spec"]["template"]["spec"]["containers"][0]["args"][0]
        self.assertIn("timeout 3 bash -c", script)
        self.assertIn("/dev/tcp/ssl-proxy-schema-migrator-keycloak/8080", script)
        self.assertNotIn("curl ", script)

    def test_keycloak_custom_login_theme_is_packaged_and_mounted(self) -> None:
        deployment = next(
            resource
            for resource in documents(
                (ROOT / "cyber-stack/base/schema-migrator/keycloak.yaml").read_text()
            )
            if resource["kind"] == "Deployment"
        )
        pod_spec = deployment["spec"]["template"]["spec"]
        keycloak_container = next(
            container for container in pod_spec["containers"]
            if container["name"] == "keycloak"
        )
        theme_mount = next(
            mount for mount in keycloak_container["volumeMounts"]
            if mount["name"] == "login-theme"
        )
        self.assertEqual("/opt/keycloak/themes/custom-login", theme_mount["mountPath"])
        self.assertTrue(theme_mount["readOnly"])
        self.assertTrue(all(
            mount["name"] != "login-theme"
            for container in pod_spec["initContainers"]
            for mount in container.get("volumeMounts", [])
        ))

        theme_volume = next(
            volume for volume in pod_spec["volumes"]
            if volume["name"] == "login-theme"
        )
        self.assertEqual(
            "ssl-proxy-schema-migrator-keycloak-theme",
            theme_volume["configMap"]["name"],
        )
        self.assertEqual(
            {
                "theme.properties": "login/theme.properties",
                "login.ftl": "login/login.ftl",
                "template.ftl": "login/template.ftl",
                "custom-login.css": "login/resources/css/custom-login.css",
            },
            {
                item["key"]: item["path"]
                for item in theme_volume["configMap"]["items"]
            },
        )

        kustomization = documents(
            (ROOT / "cyber-stack/base/schema-migrator/kustomization.yaml").read_text()
        )[0]
        generator = next(
            item for item in kustomization["configMapGenerator"]
            if item["name"] == "ssl-proxy-schema-migrator-keycloak-theme"
        )
        self.assertEqual(
            {
                "theme.properties=configmaps/keycloak-theme/login/theme.properties",
                "login.ftl=configmaps/keycloak-theme/login/login.ftl",
                "template.ftl=configmaps/keycloak-theme/login/template.ftl",
                "custom-login.css=configmaps/keycloak-theme/login/resources/css/custom-login.css",
            },
            set(generator["files"]),
        )

        theme_root = ROOT / "cyber-stack/base/schema-migrator/configmaps/keycloak-theme/login"
        properties = (theme_root / "theme.properties").read_text()
        login_template = (theme_root / "login.ftl").read_text()
        shell_template = (theme_root / "template.ftl").read_text()
        stylesheet = (theme_root / "resources/css/custom-login.css").read_text()
        self.assertIn("parent=keycloak.v2", properties)
        self.assertIn(
            "styles=css/styles.css css/custom-login.css?v=20261007-1",
            properties,
        )
        self.assertIn('<@layout.registrationLayout', login_template)
        self.assertIn('class="auth-page"', shell_template)
        self.assertIn('class="auth-card"', shell_template)
        self.assertIn('aria-labelledby="kc-page-title"', shell_template)
        self.assertIn('aria-live="polite"', shell_template)
        self.assertIn("startSessionPolling", shell_template)
        self.assertIn("checkAuthSession", shell_template)
        self.assertIn('<#nested "socialProviders">', shell_template)
        self.assertIn("prefers-reduced-motion: reduce", stylesheet)
        self.assertIn(":focus-visible", stylesheet)
        self.assertIn(".login-pf body#keycloak-bg", stylesheet)

    def test_keycloak_rollout_keeps_an_available_backend(self) -> None:
        deployment = next(
            resource
            for resource in documents(
                (ROOT / "cyber-stack/base/schema-migrator/keycloak.yaml").read_text()
            )
            if resource["kind"] == "Deployment"
        )
        self.assertEqual(
            {
                "type": "RollingUpdate",
                "rollingUpdate": {"maxSurge": 1, "maxUnavailable": 0},
            },
            deployment["spec"]["strategy"],
        )

    def test_internal_jwks_clients_can_reach_keycloak_without_management_access(self) -> None:
        resources = documents(
            (ROOT / "cyber-stack/base/schema-migrator/keycloak.yaml").read_text()
        )
        policy = next(resource for resource in resources if resource["kind"] == "NetworkPolicy")

        def allows(labels: dict[str, str], port: int) -> bool:
            return any(
                any(entry["port"] == port for entry in rule.get("ports", []))
                and any(
                    "namespaceSelector" not in peer
                    and "podSelector" in peer
                    and all(
                        labels.get(key) == value
                        for key, value in peer["podSelector"].get("matchLabels", {}).items()
                    )
                    for peer in rule.get("from", [])
                )
                for rule in policy["spec"]["ingress"]
            )

        for path, variable in (
            ("schema-migrator/backend.yaml", "BEDROCK_KEYCLOAK_JWKS_URI"),
            ("atheros-search/deployment.yaml", "ATHSEARCH_JWT_JWKS_URI"),
        ):
            with self.subTest(workload=path):
                workload = documents((ROOT / "cyber-stack/base" / path).read_text())[0]
                template = workload["spec"]["template"]
                env = template["spec"]["containers"][0]["env"]
                jwks = next(entry["value"] for entry in env if entry["name"] == variable)
                self.assertTrue(jwks.startswith("http://ssl-proxy-schema-migrator-keycloak:8080/"))
                labels = template["metadata"]["labels"]
                self.assertTrue(allows(labels, 8080), f"{path} cannot fetch Keycloak signing keys")
                self.assertFalse(allows(labels, 9000), f"{path} can access Keycloak management")

        self.assertFalse(allows({"app.kubernetes.io/component": "schema-migrator-ui"}, 8080))

    def test_alloy_positions_requires_empty_dir_without_host_path(self) -> None:
        rendered = alloy()
        self.assertEqual(
            [], check_gitops._check_prod_alloy_positions(rendered, "prod")
        )

        positions = rendered[0]["spec"]["template"]["spec"]["volumes"][0]
        positions.pop("emptyDir")
        positions["hostPath"] = {"path": "/var/lib/alloy"}
        self.assertEqual(
            1, len(check_gitops._check_prod_alloy_positions(rendered, "prod"))
        )

    def test_keycloak_bootstrap_and_main_use_external_postgres(self) -> None:
        rendered = keycloak()
        self.assertEqual(
            [], check_gitops._check_prod_keycloak_external_postgres(rendered, "prod")
        )

        bootstrap = next(
            container
            for container in rendered[0]["spec"]["template"]["spec"][
                "initContainers"
            ]
            if container["name"] == "bootstrap-admin-service"
        )
        entry = bootstrap["env"][1]
        entry.pop("valueFrom")
        entry["value"] = "ssl-proxy-postgres"
        errors = check_gitops._check_prod_keycloak_external_postgres(rendered, "prod")
        self.assertTrue(any("bootstrap-admin-service" in error for error in errors))

        bootstrap["env"][0]["value"] = "postgresql"
        errors = check_gitops._check_prod_keycloak_external_postgres(rendered, "prod")
        self.assertTrue(any("KC_DB must use the postgres vendor" in error for error in errors))

    def test_pgbouncer_routes_to_the_external_postgres_contract(self) -> None:
        rendered = pgbouncer()
        self.assertEqual(
            [],
            check_gitops._check_prod_pgbouncer_external_postgres(rendered, "prod"),
        )

        renderer = rendered[0]["spec"]["template"]["spec"]["initContainers"][0]
        renderer["env"][0]["valueFrom"]["configMapKeyRef"]["name"] = "wrong-endpoint"
        errors = check_gitops._check_prod_pgbouncer_external_postgres(rendered, "prod")
        self.assertTrue(any("POSTGRES_HOST" in error for error in errors))

        pgbouncer_container = rendered[0]["spec"]["template"]["spec"]["containers"][0]
        pgbouncer_container["securityContext"].pop("runAsUser")
        errors = check_gitops._check_prod_pgbouncer_external_postgres(rendered, "prod")
        self.assertTrue(any("numeric postgres UID/GID 70" in error for error in errors))

        pgbouncer_container["securityContext"]["runAsUser"] = 70
        rendered[0]["spec"]["template"]["spec"]["shareProcessNamespace"] = False
        errors = check_gitops._check_prod_pgbouncer_external_postgres(rendered, "prod")
        self.assertTrue(any("shared process namespace" in error for error in errors))

    def test_keycloak_bootstrap_runs_after_home_preparation(self) -> None:
        rendered = keycloak()
        init_containers = rendered[0]["spec"]["template"]["spec"][
            "initContainers"
        ]
        init_containers.insert(0, init_containers.pop())

        errors = check_gitops._check_prod_keycloak_external_postgres(rendered, "prod")
        self.assertTrue(
            any("prepare keycloak-home" in error for error in errors)
        )

    def test_octopus_runtime_requires_all_lanes_and_rejects_retired_cutover_inputs(self) -> None:
        rendered = octopus()
        self.assertEqual(
            [], check_gitops._check_octopus_runtime(rendered, "prod")
        )

        environment = rendered[0]["spec"]["template"]["spec"]["containers"][0][
            "env"
        ]
        environment.append(
            {"name": "OCTOPUS_CUTOVER_ARTIFACT_PATH", "value": "/fake/cutover.json"}
        )
        next(
            entry
            for entry in environment
            if entry["name"] == "OCTOPUS_CONSUMERS_ENABLED"
        )["value"] = "false"
        next(
            entry
            for entry in environment
            if entry["name"] == "OCTOPUS_ENABLED_PROCESSORS"
        )["value"] = "sync-scan-ingestion"
        rendered[0]["spec"]["replicas"] = 4

        errors = check_gitops._check_octopus_runtime(rendered, "prod")
        self.assertTrue(any("exactly 1 replica" in error for error in errors))
        self.assertTrue(any("OCTOPUS_CONSUMERS_ENABLED=true" in error for error in errors))
        self.assertTrue(any("complete processor catalog" in error for error in errors))
        self.assertTrue(any("retired cutover inputs" in error for error in errors))

    def test_octopus_allows_the_explicit_broker_drain_profile(self) -> None:
        rendered = octopus()
        deployment = rendered[0]
        deployment["spec"]["template"]["metadata"] = {
            "annotations": {
                check_gitops.OCTOPUS_BROKER_DRAIN_PROFILE_ANNOTATION:
                    check_gitops.OCTOPUS_BROKER_DRAIN_PROFILE
            }
        }
        environment = deployment["spec"]["template"]["spec"]["containers"][0]["env"]
        next(
            entry
            for entry in environment
            if entry["name"] == "OCTOPUS_ENABLED_PROCESSORS"
        )["value"] = ",".join(sorted(check_gitops.OCTOPUS_BROKER_DRAIN_PROCESSORS))

        self.assertEqual([], check_gitops._check_octopus_runtime(rendered, "prod"))

    def test_octopus_wireless_inventory_requires_both_workers_and_shadow_mode(self) -> None:
        rendered = octopus()
        template = rendered[0]["spec"]["template"]
        template["metadata"] = {
            "annotations": {
                check_gitops.OCTOPUS_BROKER_DRAIN_PROFILE_ANNOTATION:
                    check_gitops.OCTOPUS_WIRELESS_INVENTORY_PROFILE
            }
        }
        environment = template["spec"]["containers"][0]["env"]
        mode = {"name": "WIRELESS_PROJECTION_MODE", "value": "shadow"}
        environment.append(mode)
        selection = next(
            entry for entry in environment if entry["name"] == "OCTOPUS_ENABLED_PROCESSORS"
        )
        processors = check_gitops.OCTOPUS_WIRELESS_INVENTORY_PROCESSORS
        selection["value"] = ",".join(sorted(processors))

        self.assertEqual([], check_gitops._check_octopus_runtime(rendered, "prod"))

        mode["value"] = "projected"
        selection["value"] = ",".join(sorted(processors - {"wireless-frame-normalizer"}))
        errors = check_gitops._check_octopus_runtime(rendered, "prod")
        self.assertTrue(any("WIRELESS_PROJECTION_MODE=shadow" in error for error in errors))
        self.assertTrue(any("missing=wireless-frame-normalizer" in error for error in errors))

    def test_octopus_rejects_surging_singleton_rollout(self) -> None:
        for strategy in ({}, {"type": "RollingUpdate"},
                         {"type": "Recreate", "rollingUpdate": {"maxSurge": 1}}):
            with self.subTest(strategy=strategy):
                rendered = octopus()
                rendered[0]["spec"]["strategy"] = strategy
                errors = check_gitops._check_octopus_runtime(rendered, "prod")
                self.assertTrue(any("Recreate" in error for error in errors))

    def test_octopus_schema_checksum_matches_canonical_manifest(self) -> None:
        rendered = octopus()
        self.assertEqual(
            [],
            check_gitops._check_octopus_schema_contract(
                rendered, "prod", "canonical-checksum"
            ),
        )

        environment = rendered[0]["spec"]["template"]["spec"]["containers"][0][
            "env"
        ]
        next(
            entry
            for entry in environment
            if entry["name"] == "POSTGRES_SCHEMA_MANIFEST_SHA256"
        )["value"] = "stale-checksum"
        errors = check_gitops._check_octopus_schema_contract(
            rendered, "prod", "canonical-checksum"
        )
        self.assertTrue(any("octopus_core/manifest.yaml" in error for error in errors))

    def test_atheros_schema_checksum_matches_canonical_manifest(self) -> None:
        rendered = atheros()
        self.assertEqual(
            [],
            check_gitops._check_atheros_schema_contract(
                rendered, "prod", "canonical-checksum"
            ),
        )

        environment = rendered[0]["spec"]["template"]["spec"]["containers"][0][
            "env"
        ]
        next(
            entry
            for entry in environment
            if entry["name"] == "ATHSEARCH_SCHEMA_MANIFEST_SHA256"
        )["value"] = "stale-checksum"
        errors = check_gitops._check_atheros_schema_contract(
            rendered, "prod", "canonical-checksum"
        )
        self.assertTrue(any("atheros_search/manifest.yaml" in error for error in errors))

        environment[:] = [
            entry
            for entry in environment
            if entry["name"] != "ATHSEARCH_SCHEMA_MANIFEST_SHA256"
        ]
        errors = check_gitops._check_atheros_schema_contract(
            rendered, "prod", "canonical-checksum"
        )
        self.assertTrue(
            any("ATHSEARCH_SCHEMA_MANIFEST_SHA256" in error for error in errors)
        )

    def test_deployed_atheros_checksum_matches_repository_manifest(self) -> None:
        expected = check_gitops._atheros_contract_checksum(ROOT, [])
        self.assertIsNotNone(expected)
        rendered = check_gitops._load_documents(
            (ROOT / "cyber-stack/base/atheros-search/deployment.yaml").read_text(),
            "cyber-stack/base/atheros-search/deployment.yaml",
            [],
        )
        assert rendered is not None
        self.assertEqual(
            [],
            check_gitops._check_atheros_schema_contract(
                rendered,
                "cyber-stack/base/atheros-search/deployment.yaml",
                expected,
            ),
        )


class OperationsDeliveryContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.environments = {}
        for environment in ("prod", "staging"):
            rendered = []
            for slice_name in ("app-stack", "data-plane"):
                result = subprocess.run(
                    ["kustomize", "build", "--load-restrictor", "LoadRestrictionsNone",
                     str(ROOT / "cyber-stack/matrix" / environment / slice_name)],
                    check=True, capture_output=True, text=True,
                )
                rendered.extend(documents(result.stdout))
            cls.environments[environment] = rendered

    def test_schema_promotion_holds_production_and_keeps_staging_current(self) -> None:
        for environment, rendered in self.environments.items():
            with self.subTest(environment=environment):
                if environment == "prod":
                    expected = check_gitops.PRODUCTION_SCHEMA_CONTRACT
                else:
                    expected = {
                        "octopus_core": check_gitops._octopus_contract_checksum(ROOT, []),
                        "atheros_search": check_gitops._atheros_contract_checksum(ROOT, []),
                        "executor_marker": check_gitops._schema_migrator_contract_marker(ROOT, []),
                    }
                self.assertEqual([], check_gitops._check_octopus_schema_contract(rendered, environment, expected["octopus_core"]))
                self.assertEqual([], check_gitops._check_atheros_schema_contract(rendered, environment, expected["atheros_search"]))
                self.assertEqual([], check_gitops._check_schema_executor_contract(rendered, f"cyber-stack/matrix/{environment}/data-plane", expected["executor_marker"]))

    def test_operational_upstreams_use_internal_services(self) -> None:
        for environment, rendered in self.environments.items():
            with self.subTest(environment=environment):
                search = next(doc for doc in rendered if doc.get("kind") == "Deployment"
                              and doc["metadata"]["name"] == "ssl-proxy-atheros-search")
                container = next(item for item in search["spec"]["template"]["spec"]["containers"]
                                 if item["name"] == "atheros-search")
                env = {item["name"]: item.get("value") for item in container["env"]}
                self.assertEqual("http://ssl-proxy-proxy-observability:9098/internal/telemetry",
                                 env["ATHSEARCH_PROXY_TELEMETRY_URL"])
                self.assertEqual("http://ssl-proxy-stats-reader:8080/public/stats",
                                 env["ATHSEARCH_OPERATIONS_STATS_URL"])

    def test_search_can_reach_only_proxy_observability_and_stats_http(self) -> None:
        search_labels = {"app.kubernetes.io/name": "ssl-proxy",
                         "app.kubernetes.io/component": "atheros-search"}
        for environment, rendered in self.environments.items():
            for target, expected_port in (("proxy", 9098), ("stats-reader", 8080)):
                with self.subTest(environment=environment, target=target):
                    ports = set()
                    for doc in rendered:
                        if doc.get("kind") != "NetworkPolicy":
                            continue
                        spec = doc["spec"]
                        if spec["podSelector"].get("matchLabels", {}).get("app.kubernetes.io/component") != target:
                            continue
                        for rule in spec.get("ingress", []):
                            for peer in rule.get("from", []):
                                selector = peer.get("podSelector", {}).get("matchLabels", {})
                                if "namespaceSelector" not in peer and "podSelector" in peer and all(
                                    search_labels.get(key) == value for key, value in selector.items()
                                ):
                                    # An omitted ports clause permits the admin listener as well.
                                    self.assertTrue(rule.get("ports"))
                                    ports.update((port.get("protocol", "TCP"), port["port"])
                                                 for port in rule["ports"])
                    self.assertEqual({("TCP", expected_port)}, ports)


if __name__ == "__main__":
    unittest.main()
