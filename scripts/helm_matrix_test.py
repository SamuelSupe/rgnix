#!/usr/bin/env python3
"""Helm chart matrix regression tests for ingress, gateway, and operator modes.

Verifies:
- `helm lint charts/rgnix`
- Fail-fast rejection of unsupported operator-mode options (`admin.tlsSecret`, `admission.enabled`)
- Probe scheme, container port, Service targetPort, and ValidatingWebhookConfiguration consistency
- Least-privilege RBAC isolation for operator vs data-plane ServiceAccounts across `watchNamespaces`
"""

import subprocess
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    raise SystemExit("PyYAML is required to run scripts/helm_matrix_test.py")

CHART = str(Path(__file__).resolve().parents[1] / "charts" / "rgnix")


def run_helm(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["helm", *args],
        text=True,
        capture_output=True,
        check=False,
    )


def render(release: str, namespace: str, *set_args: str) -> list[dict]:
    cmd = ["template", release, CHART, "--namespace", namespace]
    for item in set_args:
        cmd.extend(["--set", item])
    proc = run_helm(*cmd)
    if proc.returncode != 0:
        raise AssertionError(
            f"helm template failed unexpectedly ({' '.join(cmd)}):\n{proc.stderr}"
        )
    docs = [doc for doc in yaml.safe_load_all(proc.stdout) if doc]
    assert docs, f"expected rendered manifests for {' '.join(cmd)}"
    return docs


def expect_render_failure(release: str, namespace: str, expected_substr: str, *set_args: str) -> None:
    cmd = ["template", release, CHART, "--namespace", namespace]
    for item in set_args:
        cmd.extend(["--set", item])
    proc = run_helm(*cmd)
    assert proc.returncode != 0, (
        f"expected helm template to fail for {' '.join(cmd)}, but it succeeded"
    )
    combined = f"{proc.stdout}\n{proc.stderr}"
    assert expected_substr in combined, (
        f"expected error containing {expected_substr!r}, got:\n{combined}"
    )


def by_kind(docs: list[dict], kind: str) -> list[dict]:
    return [d for d in docs if d.get("kind") == kind]


def find_one(docs: list[dict], kind: str, name: str | None = None, namespace: str | None = None) -> dict:
    matches = []
    for d in by_kind(docs, kind):
        meta = d.get("metadata") or {}
        if name is not None and meta.get("name") != name:
            continue
        if namespace is not None and meta.get("namespace") != namespace:
            continue
        matches.append(d)
    assert len(matches) == 1, f"expected 1 {kind}(name={name}, ns={namespace}), found {len(matches)}"
    return matches[0]


def container_ports(deploy: dict) -> dict[str, int]:
    c = deploy["spec"]["template"]["spec"]["containers"][0]
    return {p["name"]: p["containerPort"] for p in c.get("ports", [])}


def verify_service_targets_exist(docs: list[dict], deploy: dict) -> None:
    ports = container_ports(deploy)
    for svc in by_kind(docs, "Service"):
        for p in svc["spec"]["ports"]:
            target = p["targetPort"]
            if isinstance(target, str):
                assert target in ports, (
                    f"Service {svc['metadata']['name']} targetPort={target!r} missing from container ports {ports}"
                )


def main() -> None:
    lint = run_helm("lint", CHART)
    assert lint.returncode == 0, f"helm lint failed:\n{lint.stdout}\n{lint.stderr}"

    # 1. Operator mode must fail fast on unsupported admin TLS and admission options.
    expect_render_failure(
        "op",
        "rgnix-system",
        "admin.tlsSecret is not supported in mode=operator",
        "mode=operator",
        "admin.tlsSecret=op-admin-tls",
    )
    expect_render_failure(
        "op",
        "rgnix-system",
        "admission.enabled is not supported in mode=operator",
        "mode=operator",
        "admission.enabled=true",
        "admission.register=true",
        "admission.tlsSecret=op-admission-tls",
        "admission.caBundle=ZmFrZQ==",
    )
    expect_render_failure(
        "op",
        "rgnix-system",
        "admission.enabled is not supported in mode=operator",
        "mode=operator",
        "admission.enabled=true",
        "admission.register=false",
        "admission.tlsSecret=op-admission-tls",
    )

    # 2. Operator baseline: HTTP probes, admin-only port, lease election args & RBAC, zero unused secrets.
    op_docs = render(
        "op",
        "rgnix-system",
        "mode=operator",
        "admin.tokenSecret.name=unused-admin-token",
        "rolloutMetrics.secret.name=unused-metrics",
        "tenancy.policyConfigMap.name=unused-tenancy",
        "xdp.banSocket.enabled=true",
    )
    op_deploy = find_one(op_docs, "Deployment", "op")
    op_pod = op_deploy["spec"]["template"]["spec"]
    op_c = op_pod["containers"][0]
    assert container_ports(op_deploy) == {"admin": 9090}
    for probe_name in ("startupProbe", "readinessProbe", "livenessProbe"):
        probe = op_c[probe_name]["httpGet"]
        assert probe["scheme"] == "HTTP", f"operator {probe_name} must use HTTP"
        assert probe["port"] == "admin"
    assert not op_c.get("volumeMounts"), f"operator must not mount unused volumes: {op_c.get('volumeMounts')}"
    assert not op_pod.get("volumes"), f"operator must not attach unused volumes: {op_pod.get('volumes')}"
    args = op_c["args"]
    assert args[0] == "operator"
    assert "--lease-namespace=rgnix-system" in args
    assert "--lease-name=op-operator-leader" in args
    assert "--isolate-data-plane-namespace" not in args
    env_names = {e["name"] for e in op_c["env"]}
    assert {"POD_NAME", "POD_NAMESPACE"}.issubset(env_names)
    assert not any(n.startswith("RGNIX_EXPERIMENT_METRICS") for n in env_names)
    assert not by_kind(op_docs, "ValidatingWebhookConfiguration")
    verify_service_targets_exist(op_docs, op_deploy)
    op_svc_names = [s["metadata"]["name"] for s in by_kind(op_docs, "Service")]
    assert op_svc_names == ["op-metrics"], (
        f"operator mode must render only metrics Service (no data-plane/admission Service), got {op_svc_names}"
    )
    # Operator ClusterRole must not read Secrets; operator leader Role grants leases only in release ns.
    op_cr = find_one(op_docs, "ClusterRole", "rgnix-system-op")
    for rule in op_cr["rules"]:
        assert "secrets" not in rule.get("resources", []), f"operator ClusterRole must not access secrets: {rule}"
    op_lease_role = find_one(op_docs, "Role", "op-operator-leader", "rgnix-system")
    assert op_lease_role["rules"] == [
        {
            "apiGroups": ["coordination.k8s.io"],
            "resources": ["leases"],
            "verbs": ["get", "create", "update", "list", "delete"],
        },
        {
            "apiGroups": ["rgnix.io"],
            "resources": ["gatewayproxyconfigs"],
            "verbs": ["get", "list", "watch"],
        },
    ]

    # 2b. Operator mode decouples operator replicas from data-plane replicas and renders GatewayProxyConfig + parametersRef.
    dp_cfg_docs = render(
        "op",
        "rgnix-system",
        "mode=operator",
        "replicaCount=3",
        "operator.dataPlane.replicas=5",
        "operator.dataPlane.autoscaling.enabled=true",
        "operator.dataPlane.autoscaling.minReplicas=2",
        "operator.dataPlane.autoscaling.maxReplicas=10",
        "operator.dataPlane.autoscaling.targetCpuUtilizationPercentage=70",
        "operator.dataPlane.pdb.enabled=true",
        "operator.dataPlane.pdb.minAvailable=1",
        "operator.dataPlane.resources.requests.cpu=250m",
        "operator.dataPlane.shutdown.enabled=true",
    )
    dp_op_deploy = find_one(dp_cfg_docs, "Deployment", "op")
    assert dp_op_deploy["spec"]["replicas"] == 3
    dp_op_args = dp_op_deploy["spec"]["template"]["spec"]["containers"][0]["args"]
    assert "--replicas=5" in dp_op_args
    gc = find_one(dp_cfg_docs, "GatewayClass", "rgnix")
    assert gc["spec"]["parametersRef"] == {
        "group": "rgnix.io",
        "kind": "GatewayProxyConfig",
        "name": "op-dataplane-defaults",
        "namespace": "rgnix-system",
    }
    gpc = find_one(dp_cfg_docs, "GatewayProxyConfig", "op-dataplane-defaults", "rgnix-system")
    assert "replicas" not in gpc["spec"], "GatewayProxyConfig must omit spec.replicas when autoscaling.enabled=true"
    assert gpc["spec"]["autoscaling"]["maxReplicas"] == 10
    assert gpc["spec"]["pdb"]["minAvailable"] == 1
    assert gpc["spec"]["resources"]["requests"]["cpu"] == "250m"
    assert gpc["spec"]["shutdown"]["enabled"] is True

    # 3. Operator mode + watchNamespaces: per-namespace SA isolation by default (no cross-ns Secret leak).
    iso_docs = render(
        "op",
        "rgnix-system",
        "mode=operator",
        "watchNamespaces={team-a,team-b}",
    )
    iso_deploy = find_one(iso_docs, "Deployment", "op")
    iso_args = iso_deploy["spec"]["template"]["spec"]["containers"][0]["args"]
    assert "--isolate-data-plane-namespace" in iso_args
    dp_cr = find_one(iso_docs, "ClusterRole", "rgnix-system-op-dataplane")
    for rule in dp_cr["rules"]:
        assert "secrets" not in rule.get("resources", []), (
            f"namespace-scoped dataplane ClusterRole must not access cluster-wide secrets: {rule}"
        )
    for ns in ("team-a", "team-b"):
        rb = find_one(iso_docs, "RoleBinding", "op-dataplane-leader", ns)
        assert rb["subjects"] == [
            {"kind": "ServiceAccount", "name": "op-dataplane", "namespace": ns}
        ], f"namespace {ns} dataplane RoleBinding leaked cross-namespace subjects: {rb['subjects']}"
        assert not [
            r
            for r in by_kind(iso_docs, "RoleBinding")
            if r["metadata"].get("namespace") == ns
            and r["metadata"]["name"].endswith("-dataplane-watch")
        ], "cross-namespace dataplane-watch RoleBinding must be omitted by default"

    # Explicit opt-in for cross-namespace watch in operator mode restores cross-ns RoleBindings.
    cross_docs = render(
        "op",
        "rgnix-system",
        "mode=operator",
        "watchNamespaces={team-a,team-b}",
        "rbac.operatorCrossNamespaceWatch=true",
    )
    cross_deploy = find_one(cross_docs, "Deployment", "op")
    cross_args = cross_deploy["spec"]["template"]["spec"]["containers"][0]["args"]
    assert "--isolate-data-plane-namespace" not in cross_args
    for ns in ("team-a", "team-b"):
        rb = find_one(cross_docs, "RoleBinding", "rgnix-system-op-dataplane-watch", ns)
        subject_nss = {s["namespace"] for s in rb["subjects"]}
        assert subject_nss == {"team-a", "team-b"}

    # 4. Matrix over ingress and gateway modes for admin TLS, admission (register=true/false), and watchNamespaces.
    for mode in ("ingress", "gateway"):
        for admin_tls in ("", "adm-tls-secret"):
            for admission_enabled in (False, True):
                for admission_register in ((False, True) if admission_enabled else (False,)):
                    sets = [f"mode={mode}"]
                    if admin_tls:
                        sets.append(f"admin.tlsSecret={admin_tls}")
                    if admission_enabled:
                        sets.extend(
                            [
                                "admission.enabled=true",
                                f"admission.register={'true' if admission_register else 'false'}",
                                "admission.tlsSecret=wb-tls",
                                "admission.caBundle=ZmFrZS1jYQ==",
                            ]
                        )
                    sets.append("admin.authMaxStaleSeconds=45")
                    docs = render("rel", "edge", *sets)
                    deploy = find_one(docs, "Deployment", "rel")
                    verify_service_targets_exist(docs, deploy)
                    c = deploy["spec"]["template"]["spec"]["containers"][0]
                    args = c["args"]
                    assert "--admin-auth-max-stale-seconds=45" in args
                    expected_scheme = "HTTPS" if admin_tls else "HTTP"
                    for probe_name in ("startupProbe", "readinessProbe", "livenessProbe"):
                        assert c[probe_name]["httpGet"]["scheme"] == expected_scheme
                    if admin_tls:
                        assert "--admin-tls-cert=/etc/rgnix/admin-tls/tls.crt" in args
                        assert "--admin-tls-key=/etc/rgnix/admin-tls/tls.key" in args
                    else:
                        assert not any(a.startswith("--admin-tls-cert=") for a in args)

                    ports = container_ports(deploy)
                    webhooks = by_kind(docs, "ValidatingWebhookConfiguration")
                    adm_svcs = [s for s in by_kind(docs, "Service") if s["metadata"]["name"] == "rel-admission"]
                    if admission_enabled:
                        assert "admission" in ports
                        assert len(adm_svcs) == 1
                        assert "--admission-listen=0.0.0.0:9443" in args
                        assert len(webhooks) == (1 if admission_register else 0)
                    else:
                        assert "admission" not in ports
                        assert not adm_svcs
                        assert not webhooks

        # Namespace-scoped watchNamespaces must not grant cluster-wide Secrets in ingress/gateway mode.
        ns_docs = render("rel", "edge", f"mode={mode}", "watchNamespaces={app-ns}")
        cr = find_one(ns_docs, "ClusterRole", "edge-rel")
        for rule in cr["rules"]:
            assert "secrets" not in rule.get("resources", []), (
                f"{mode} watchNamespaces ClusterRole must not read cluster-wide secrets: {rule}"
            )
        role = find_one(ns_docs, "Role", "edge-rel-watch", "app-ns")
        assert any("secrets" in r.get("resources", []) for r in role["rules"])

        # 5. Issue #4 Phase 2 & #11: allowClusterWideWatch=false fail-fast, named Secrets Role split,
        # secretLabelSelector & pluginTrustConfigMap propagation.
        expect_render_failure(
            "rel",
            "edge",
            "allowClusterWideWatch=false",
            f"mode={mode}",
            "rbac.allowClusterWideWatch=false",
        )
        expect_render_failure(
            "rel",
            "edge",
            "allowedSecretNames",
            f"mode={mode}",
            "rbac.allowedSecretNames={tls-edge}",
        )
        scoped_docs = render(
            "rel",
            "edge",
            f"mode={mode}",
            "watchNamespaces={app-ns}",
            "rbac.allowClusterWideWatch=false",
            "rbac.secretLabelSelector=rgnix.io/secret-usage=gateway",
            "rbac.allowedSecretNames={tls-edge,jwt-jwks}",
            "tenancy.pluginTrustConfigMap.name=platform-plugin-trust",
        )
        scoped_watch_role = find_one(scoped_docs, "Role", "edge-rel-watch", "app-ns")
        for rule in scoped_watch_role["rules"]:
            assert "secrets" not in rule.get("resources", []), (
                f"{mode} watch Role must omit broad secrets when allowedSecretNames is set: {rule}"
            )
        scoped_sec_role = find_one(scoped_docs, "Role", "edge-rel-secrets", "app-ns")
        assert scoped_sec_role["rules"] == [
            {
                "apiGroups": [""],
                "resources": ["secrets"],
                "resourceNames": ["tls-edge", "jwt-jwks"],
                "verbs": ["get"],
            }
        ]
        scoped_args = find_one(scoped_docs, "Deployment", "rel")["spec"]["template"]["spec"]["containers"][0]["args"]
        assert "--secret-label-selector=rgnix.io/secret-usage=gateway" in scoped_args
        assert "--plugin-trust-policy-file=/etc/rgnix/plugin-trust/plugin-trust.json" in scoped_args

    # Operator mode also enforces allowClusterWideWatch=false, named Secret split, and secretLabelSelector.
    expect_render_failure(
        "op",
        "rgnix-system",
        "allowClusterWideWatch=false",
        "mode=operator",
        "rbac.allowClusterWideWatch=false",
    )
    op_scoped = render(
        "op",
        "rgnix-system",
        "mode=operator",
        "watchNamespaces={team-a}",
        "rbac.allowClusterWideWatch=false",
        "rbac.secretLabelSelector=rgnix.io/secret-usage=gateway",
        "rbac.allowedSecretNames={edge-cert}",
    )
    op_scoped_args = find_one(op_scoped, "Deployment", "op")["spec"]["template"]["spec"]["containers"][0]["args"]
    assert "--secret-label-selector=rgnix.io/secret-usage=gateway" in op_scoped_args
    dp_leader_role = find_one(op_scoped, "Role", "op-dataplane-leader", "team-a")
    for rule in dp_leader_role["rules"]:
        assert "secrets" not in rule.get("resources", [])
    dp_sec_role = find_one(op_scoped, "Role", "op-dataplane-secrets", "team-a")
    assert dp_sec_role["rules"][0]["resourceNames"] == ["edge-cert"]
    assert dp_sec_role["rules"][0]["verbs"] == ["get"]

    # The operator passes these settings on to its managed gateways. Explicit
    # false must survive templating and Kubernetes requires string env values.
    for mode in ("gateway", "operator"):
        docs = render(
            "rel", "edge", f"mode={mode}",
            "metrics.experiments.enabled=true",
            "metrics.experiments.includeExperimentId=false",
            "metrics.experiments.includeWarmup=false",
            "metrics.experiments.maxActiveExperiments=1",
            "metrics.experiments.maxSeriesGroups=4096",
        )
        container = find_one(docs, "Deployment", "rel")["spec"]["template"]["spec"]["containers"][0]
        env = {entry["name"]: entry["value"] for entry in container["env"]
               if entry["name"].startswith("RGNIX_EXPERIMENT_METRICS")}
        assert env == {
            "RGNIX_EXPERIMENT_METRICS": "true",
            "RGNIX_EXPERIMENT_METRICS_INCLUDE_EXPERIMENT_ID": "false",
            "RGNIX_EXPERIMENT_METRICS_INCLUDE_VARIANT": "true",
            "RGNIX_EXPERIMENT_METRICS_INCLUDE_TRAFFIC_TYPE": "true",
            "RGNIX_EXPERIMENT_METRICS_INCLUDE_WARMUP": "false",
            "RGNIX_EXPERIMENT_METRICS_MAX_ACTIVE_EXPERIMENTS": "1",
            "RGNIX_EXPERIMENT_METRICS_MAX_SERIES_GROUPS": "4096",
        }, (mode, env)
    for key, invalid in (("maxActiveExperiments", 0), ("maxSeriesGroups", 4097)):
        expect_render_failure(
            "rel", "edge", f"metrics.experiments.{key}",
            "mode=gateway", "metrics.experiments.enabled=true",
            f"metrics.experiments.{key}={invalid}",
        )

    # 6. OpenShift podSecurityContext=null, imagePullSecrets, custom ServiceAccount & runtime knobs.
    os_docs = render(
        "os",
        "edge",
        "mode=gateway",
        "podSecurityContext=null",
        "imagePullSecrets[0]=regcred",
        "serviceAccount.create=true",
        "serviceAccount.name=custom-sa",
        "serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=arn:aws:iam::123:role/gw",
        "pdb.maxUnavailable=1",
        "maxMirrors=128",
        "rateLimitTableCapacity=65536",
        "defense.taintTableCapacity=32768",
        "defense.maxTarpitConcurrent=256",
        "defense.forensicRingCapacity=4096",
        "storage.cache.enabled=true",
        "storage.cache.keysSizeBytes=33554432",
        "storage.emptyDir.sizeLimit=2Gi",
    )
    os_deploy = find_one(os_docs, "Deployment", "os")
    os_pod = os_deploy["spec"]["template"]["spec"]
    assert "securityContext" not in os_pod, f"podSecurityContext=null must omit Pod securityContext: {os_pod.get('securityContext')}"
    assert os_pod["imagePullSecrets"] == [{"name": "regcred"}]
    assert os_pod["serviceAccountName"] == "custom-sa"
    os_sa = find_one(os_docs, "ServiceAccount", "custom-sa")
    assert os_sa["metadata"]["annotations"]["eks.amazonaws.com/role-arn"] == "arn:aws:iam::123:role/gw"
    os_pdb = find_one(os_docs, "PodDisruptionBudget", "os")
    assert os_pdb["spec"]["maxUnavailable"] == 1 and "minAvailable" not in os_pdb["spec"]
    os_args = os_pod["containers"][0]["args"]
    for expected_flag in (
        "--max-mirrors=128",
        "--rate-limit-table-capacity=65536",
        "--taint-table-capacity=32768",
        "--max-tarpit-concurrent=256",
        "--forensic-ring-capacity=4096",
        "--cache-keys-size=33554432",
    ):
        assert expected_flag in os_args, f"missing {expected_flag} in {os_args}"
    cache_vol = next(v for v in os_pod["volumes"] if v["name"] == "cache-storage")
    assert cache_vol["emptyDir"]["sizeLimit"] == "2Gi"

    # 7. Operator mode propagates extraArgs, reportReplicas, adminListen, listenHost, and imagePullSecrets.
    op_ext_docs = render(
        "op",
        "rgnix-system",
        "mode=operator",
        "reportReplicas=true",
        "adminListen=[::]:9091",
        "imagePullSecrets[0]=corp-reg",
        "extraArgs[0]=--data-plane-extra-arg=--require-pqc",
        "operator.dataPlane.listenHost=::",
        "operator.dataPlane.runtime.http3=true",
    )
    op_ext_deploy = find_one(op_ext_docs, "Deployment", "op")
    op_ext_pod = op_ext_deploy["spec"]["template"]["spec"]
    op_ext_args = op_ext_pod["containers"][0]["args"]
    assert op_ext_pod["imagePullSecrets"] == [{"name": "corp-reg"}]
    for expected_flag in (
        "--admin-listen=[::]:9091",
        "--admin-port=9091",
        "--report-replicas=true",
        "--data-plane-listen-host=::",
        "--data-plane-image-pull-secret=corp-reg",
        "--data-plane-extra-arg=--require-pqc",
    ):
        assert expected_flag in op_ext_args, f"missing {expected_flag} in {op_ext_args}"
    op_ext_gpc = find_one(op_ext_docs, "GatewayProxyConfig", "op-dataplane-defaults", "rgnix-system")
    assert op_ext_gpc["spec"]["runtime"]["http3"] is True

    # 8. XDP DaemonSet initContainer sets resources and honors imagePullSecrets + custom hostPaths.
    xdp_docs = render(
        "edge",
        "rgnix-system",
        "xdp.enabled=true",
        "xdp.image.tag=2.3.4",
        "xdp.policyConfigMap=xdp-policy",
        "imagePullSecrets[0]=xdp-reg",
        "xdp.hostPaths.bpf=/custom/bpf",
    )
    xdp_ds = find_one(xdp_docs, "DaemonSet", "edge-xdp", "rgnix-system")
    xdp_pod = xdp_ds["spec"]["template"]["spec"]
    assert xdp_pod["imagePullSecrets"] == [{"name": "xdp-reg"}]
    init_c = xdp_pod["initContainers"][0]
    assert init_c["name"] == "verify-policy"
    assert init_c["resources"]["limits"]["memory"] == "256Mi"
    bpf_vol = next(v for v in xdp_pod["volumes"] if v["name"] == "bpf")
    assert bpf_vol["hostPath"]["path"] == "/custom/bpf"

    # 9. Security & stability Helm regression tests: integer CLI formatting (no scientific notation),
    #    collision-free HTTP/3 UDP port names, defensePrometheusRule float thresholds, and null sections.
    sec_docs = render(
        "sec",
        "edge",
        "mode=gateway",
        "hyper.http3=true",
        "storage.cache.enabled=true",
        "artifacts.cache.enabled=true",
        "gateway.extraPorts[0].name=https-tenant-alpha",
        "gateway.extraPorts[0].protocol=https",
        "gateway.extraPorts[0].port=8443",
        "gateway.extraPorts[1].name=https-tenant-beta",
        "gateway.extraPorts[1].protocol=https",
        "gateway.extraPorts[1].port=9443",
        "metrics.enabled=true",
        "metrics.defensePrometheusRule.enabled=true",
        "metrics.defensePrometheusRule.blockRateThreshold=0",
        "metrics.defensePrometheusRule.interval=15s",
    )
    sec_deploy = find_one(sec_docs, "Deployment", "sec")
    sec_c = sec_deploy["spec"]["template"]["spec"]["containers"][0]
    sec_args = sec_c["args"]
    assert "--cache-max-size=268435456" in sec_args, f"float scientific notation leak in {sec_args}"
    assert "--plugin-cache-max-bytes=134217728" in sec_args, f"float scientific notation leak in {sec_args}"
    assert not any("e+" in a for a in sec_args), f"unexpected scientific notation in args: {sec_args}"
    sec_udp_ports = [p["name"] for p in sec_c["ports"] if p.get("protocol") == "UDP"]
    assert "q-8443" in sec_udp_ports and "q-9443" in sec_udp_ports, f"UDP port collision: {sec_udp_ports}"
    assert len(sec_udp_ports) == len(set(sec_udp_ports)), f"duplicate UDP port names: {sec_udp_ports}"
    assert all(len(n) <= 15 for n in sec_udp_ports)
    verify_service_targets_exist(sec_docs, sec_deploy)
    prom_rule = find_one(sec_docs, "PrometheusRule", "sec-defense")
    assert prom_rule["spec"]["groups"][0]["interval"] == "15s"
    block_rule = next(r for r in prom_rule["spec"]["groups"][0]["rules"] if r["alert"] == "RgnixDefenseBlockSpike")
    assert block_rule["expr"].endswith("> 0"), f"explicit 0 threshold must not fall back to default: {block_rule['expr']}"

    # Optional sections explicitly set to null must render cleanly without nil-pointer template errors.
    null_docs = render(
        "nullsafe",
        "edge",
        "mode=gateway",
        "admission=null",
        "otlpLogs=null",
        "otlpTraces=null",
        "rolloutMetrics=null",
        "tenancy=null",
        "admin=null",
        "xdp=null",
    )
    assert find_one(null_docs, "Deployment", "nullsafe")

    # 10. Multi-distribution coexistence & enterprise Helm knobs:
    #     controllerName, fieldManager, binaryName, clusterDomain, createIngressClass=false,
    #     rbac.create=false, allowedSecretNames CLI propagation, decoupled operator.dataPlane.adminPort,
    #     serviceAccountNamespaces, and operator dataplane ClusterRole omitting gatewayclasses/status.
    dist_op = render(
        "acme-op",
        "rgnix-system",
        "mode=operator",
        "controllerName=acme.io/gateway-controller",
        "fieldManager=acme-operator",
        "binaryName=acme-gw",
        "clusterDomain=corp.local",
        "operator.dataPlane.adminPort=19090",
        "operator.dataPlane.serviceAccountNamespaces={team-x,team-y}",
    )
    dist_gc = find_one(dist_op, "GatewayClass", "rgnix")
    assert dist_gc["spec"]["controllerName"] == "acme.io/gateway-controller"
    dist_op_c = find_one(dist_op, "Deployment", "acme-op")["spec"]["template"]["spec"]["containers"][0]
    dist_op_args = dist_op_c["args"]
    for flag in (
        "--controller-name=acme.io/gateway-controller",
        "--field-manager=acme-operator",
        "--data-plane-binary-name=acme-gw",
        "--admin-port=19090",
    ):
        assert flag in dist_op_args, f"missing {flag} in {dist_op_args}"
    assert dist_op_c["lifecycle"]["preStop"]["exec"]["command"][0] == "acme-gw"
    dist_env = {e["name"]: e.get("value") for e in dist_op_c["env"]}
    assert dist_env.get("RGNIX_K8S_CLUSTER_DOMAIN") == "corp.local"
    for ns in ("rgnix-system", "team-x", "team-y"):
        find_one(dist_op, "ServiceAccount", "acme-op-dataplane", ns)
    dp_cr_dist = find_one(dist_op, "ClusterRole", "rgnix-system-acme-op-dataplane")
    for rule in dp_cr_dist["rules"]:
        assert "gatewayclasses/status" not in rule.get("resources", []), (
            f"operator dataplane ClusterRole must not request gatewayclasses/status: {rule}"
        )

    # Named secret propagation into CLI args across gateway, ingress, and operator modes.
    for mode in ("gateway", "ingress", "operator"):
        named_docs = render(
            "named",
            "edge",
            f"mode={mode}",
            "watchNamespaces={app-ns}",
            "rbac.allowedSecretNames={tls-edge,jwt-jwks}",
        )
        named_args = find_one(named_docs, "Deployment", "named")["spec"]["template"]["spec"]["containers"][0]["args"]
        assert "--allowed-secret-name=tls-edge" in named_args, (mode, named_args)
        assert "--allowed-secret-name=jwt-jwks" in named_args, (mode, named_args)

    # rbac.create=false and createIngressClass=false omit RBAC and IngressClass objects cleanly.
    no_rbac_docs = render(
        "norbac",
        "edge",
        "mode=ingress",
        "rbac.create=false",
        "createIngressClass=false",
        "controllerName=acme.io/ingress-controller",
        "fieldManager=acme-ingress",
    )
    for forbidden_kind in ("ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding", "IngressClass"):
        assert not by_kind(no_rbac_docs, forbidden_kind), (
            f"expected no {forbidden_kind} when rbac.create=false & createIngressClass=false"
        )
    no_rbac_args = find_one(no_rbac_docs, "Deployment", "norbac")["spec"]["template"]["spec"]["containers"][0]["args"]
    assert "--controller-name=acme.io/ingress-controller" in no_rbac_args
    assert "--field-manager=acme-ingress" in no_rbac_args

    # 11. Batch 1+2 Helm falsy-zero fixes (otlpTraces.sampleRatio=0, minReadySeconds=0)
    #     and XDP --pin-dir / --lock-dir / otlpServiceName wiring.
    zero_docs = render(
        "zero",
        "edge",
        "mode=gateway",
        "minReadySeconds=0",
        "otlpTraces.enabled=true",
        "otlpTraces.endpoint=http://otel:4318",
        "otlpTraces.sampleRatio=0",
    )
    zero_deploy = find_one(zero_docs, "Deployment", "zero")
    assert zero_deploy["spec"]["minReadySeconds"] == 0, (
        f"explicit minReadySeconds=0 must not be dropped: {zero_deploy['spec']}"
    )
    zero_env = {
        e["name"]: e.get("value")
        for e in zero_deploy["spec"]["template"]["spec"]["containers"][0].get("env", [])
    }
    assert zero_env.get("RGNIX_TRACE_SAMPLE_RATIO") == "0", (
        f"explicit otlpTraces.sampleRatio=0 must render as '0', got {zero_env}"
    )

    xdp_paths_docs = render(
        "edge",
        "rgnix-system",
        "xdp.enabled=true",
        "xdp.image.tag=2.3.8",
        "xdp.policyConfigMap=xdp-policy",
        "xdp.hostPaths.bpf=/custom/bpf",
        "xdp.hostPaths.locks=/custom/locks",
        "xdp.otlpServiceName=custom-xdp-svc",
    )
    xdp_ds2 = find_one(xdp_paths_docs, "DaemonSet", "edge-xdp", "rgnix-system")
    xdp_c2 = xdp_ds2["spec"]["template"]["spec"]["containers"][0]
    xdp_args2 = xdp_c2["args"]
    pin_idx = xdp_args2.index("--pin-dir")
    assert xdp_args2[pin_idx + 1] == "/custom/bpf/rgnix-edge", f"unexpected --pin-dir in {xdp_args2}"
    lock_idx = xdp_args2.index("--lock-dir")
    assert xdp_args2[lock_idx + 1] == "/custom/locks", f"unexpected --lock-dir in {xdp_args2}"
    xdp_env2 = {e["name"]: e.get("value") for e in xdp_c2.get("env", [])}
    assert xdp_env2.get("OTEL_SERVICE_NAME") == "custom-xdp-svc", (
        f"expected custom xdp.otlpServiceName, got {xdp_env2}"
    )

    # 12. Holistic audit Helm fixes:
    #     - RgnixFleetNotConverged requires rgnix_fleet_reporting_active == 1
    #     - Operator forwards --data-plane-ebpf-ban-socket + dataPlanePodMonitor + Service parity + extraVolumes
    #     - XDP banGid defaults from podSecurityContext.runAsGroup, supports otlpCaConfigMap & serviceMonitor
    #     - Named-secret Role/RoleBinding rendered in release namespace even when outside watchNamespaces
    audit_docs = render(
        "audit",
        "rgnix-system",
        "mode=operator",
        "watchNamespaces={team-a,team-b}",
        "rbac.operatorCrossNamespaceWatch=true",
        "rbac.allowedSecretNames={tls-edge}",
        "metrics.enabled=true",
        "metrics.dataPlanePodMonitor.enabled=true",
        "metrics.defensePrometheusRule.enabled=true",
        "podSecurityContext.runAsGroup=20202",
        "xdp.enabled=true",
        "xdp.image.tag=2.3.8",
        "xdp.policyConfigMap=xdp-policy",
        "xdp.banSocket.enabled=true",
        "xdp.otlpCaConfigMap.name=xdp-otlp-ca",
        "xdp.serviceMonitor.enabled=true",
        "extraVolumes[0].name=corp-ca",
        "extraVolumes[0].configMap.name=corp-ca",
        "extraVolumeMounts[0].name=corp-ca",
        "extraVolumeMounts[0].mountPath=/etc/corp-ca",
    )
    prom_rule = find_one(audit_docs, "PrometheusRule", "audit-defense")
    fleet_rules = [
        r for g in prom_rule["spec"]["groups"] for r in g["rules"]
        if r.get("alert") == "RgnixFleetNotConverged"
    ]
    assert fleet_rules and "rgnix_fleet_reporting_active == 1" in fleet_rules[0]["expr"], fleet_rules
    op_deploy = find_one(audit_docs, "Deployment", "audit")
    op_args = op_deploy["spec"]["template"]["spec"]["containers"][0]["args"]
    assert any(a.startswith("--data-plane-ebpf-ban-socket=") for a in op_args), op_args
    assert any(v["name"] == "corp-ca" for v in op_deploy["spec"]["template"]["spec"]["volumes"])
    find_one(audit_docs, "PodMonitor", "audit-dataplane")
    find_one(audit_docs, "PodMonitor", "audit-xdp")
    dp_sec_rb = find_one(audit_docs, "RoleBinding", "audit-dataplane-secrets", "team-a")
    rb_sub_ns = {s["namespace"] for s in dp_sec_rb["subjects"]}
    assert {"team-a", "team-b"}.issubset(rb_sub_ns), dp_sec_rb
    xdp_ds3 = find_one(audit_docs, "DaemonSet", "audit-xdp", "rgnix-system")
    xdp_c3 = xdp_ds3["spec"]["template"]["spec"]["containers"][0]
    gid_idx = xdp_c3["args"].index("--ban-socket-gid")
    assert xdp_c3["args"][gid_idx + 1] == "20202", xdp_c3["args"]
    assert any(e["name"] == "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE" for e in xdp_c3["env"])

    # Named-secret Role/RoleBinding in release namespace even when outside watchNamespaces (gateway mode)
    gwsec_docs = render(
        "gwsec",
        "rgnix-system",
        "mode=gateway",
        "watchNamespaces={team-a}",
        "rbac.allowedSecretNames={tls-edge}",
    )
    find_one(gwsec_docs, "Role", "rgnix-system-gwsec-secrets", "rgnix-system")
    find_one(gwsec_docs, "RoleBinding", "rgnix-system-gwsec-secrets", "rgnix-system")
    find_one(gwsec_docs, "Role", "rgnix-system-gwsec-secrets", "team-a")

    # Standalone Service parity fields (internalTrafficPolicy, sessionAffinity, loadBalancerSourceRanges)
    svc_docs = render(
        "svcp",
        "edge",
        "mode=gateway",
        "service.internalTrafficPolicy=Local",
        "service.sessionAffinity=ClientIP",
        "service.loadBalancerSourceRanges={198.51.100.0/24}",
    )
    svc_spec = find_one(svc_docs, "Service", "svcp")["spec"]
    assert svc_spec["internalTrafficPolicy"] == "Local"
    assert svc_spec["sessionAffinity"] == "ClientIP"
    assert svc_spec["loadBalancerSourceRanges"] == ["198.51.100.0/24"]

    print("PASS: Helm mode/TLS/admission/RBAC/experiment/OpenShift/operator/XDP matrix tests passed")


if __name__ == "__main__":
    main()
