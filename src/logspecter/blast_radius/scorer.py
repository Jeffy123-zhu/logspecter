"""确定性爆炸半径风险评分模型（0-100 + 可审计证据链）。

评分维度（满分 100）：
1. 凭证敏感度与规则等级（0-35）
2. 泄露后提权与持久化信号（0-35）：AWS IAM/STS 提权、K8s RBAC/Impersonate/Exec
3. 敏感数据访问与外泄信号（0-20）：AWS SecretsManager/SSM/S3/KMS、K8s Secrets
4. 横向扩散面与异常 IP 加权（0-10）：跨 Account/Region/Namespace 及新 Source IP
"""

from __future__ import annotations

from collections.abc import Sequence

from logspecter.blast_radius.models import AuditEvent, RiskGrade

__all__ = [
    "classify_event_signal",
    "score_blast_radius",
]

_BASE_BY_SEVERITY: dict[str, int] = {
    "critical": 30,
    "high": 22,
    "medium": 14,
    "low": 8,
    "info": 4,
}

_AWS_PRIV_ESC_ACTIONS = frozenset(
    {
        "assumerole",
        "createaccesskey",
        "attachuserpolicy",
        "attachrolepolicy",
        "putuserpolicy",
        "putrolepolicy",
        "createloginprofile",
        "updateassumerolepolicy",
        "createuser",
        "addusertogroup",
        "passrole",
        "createsecret",
    }
)

_AWS_DATA_ACCESS_ACTIONS = frozenset(
    {
        "getsecretvalue",
        "getparameter",
        "getparameters",
        "getparametersbypath",
        "getobject",
        "listbuckets",
        "decrypt",
        "getsessiontoken",
        "batchgetsecretvalue",
    }
)

_K8S_PRIV_ESC_TOKENS = (
    "clusterrolebindings",
    "rolebindings",
    "impersonate",
    "pods/exec",
    "serviceaccounts/token",
    "tokenreviews",
)

_K8S_DATA_TOKENS = (
    "secrets",
    "configmaps",
)

_GCP_PRIV_ESC_TOKENS = (
    "setiampolicy",
    "createserviceaccountkey",
    "generateaccesstoken",
    "signjwt",
    "impersonate",
    "iam.roles.create",
    "iam.roles.update",
)

_GCP_DATA_TOKENS = (
    "accesssecretversion",
    "secretmanager",
    "storage.objects.get",
    "storage.objects.list",
    "cryptokeys.decrypt",
)

_AZURE_PRIV_ESC_TOKENS = (
    "roleassignments/write",
    "roledefinitions/write",
    "elevateaccess",
    "addpassword",
    "addkey",
    "managedidentities",
)

_AZURE_DATA_TOKENS = (
    "keyvault/vaults/secrets/get",
    "keyvault/vaults/secrets/read",
    "storageaccounts/listkeys",
    "storageaccounts/listaccountkeys",
    "keyvault/vaults/keys/decrypt",
)


def classify_event_signal(event: AuditEvent) -> str:
    """识别单条审计事件属于哪类高危信号：``priv_esc`` / ``data_access`` / ``""``。"""
    action_l = event.action.lower()
    resource_l = event.resource.lower()

    if event.schema == "aws-cloudtrail":
        if action_l in _AWS_PRIV_ESC_ACTIONS:
            return "priv_esc"
        if action_l in _AWS_DATA_ACCESS_ACTIONS:
            return "data_access"
        return ""

    if event.schema == "kubernetes-audit":
        combined = f"{action_l} {resource_l}"
        if any(tok in combined for tok in _K8S_PRIV_ESC_TOKENS):
            return "priv_esc"
        if any(tok in combined for tok in _K8S_DATA_TOKENS) and any(
            verb in action_l for verb in ("get", "list", "watch")
        ):
            return "data_access"
        return ""

    if event.schema == "gcp-cloud-logging":
        combined = f"{action_l} {resource_l}"
        if any(tok in combined for tok in _GCP_PRIV_ESC_TOKENS):
            return "priv_esc"
        if any(tok in combined for tok in _GCP_DATA_TOKENS):
            return "data_access"
        return ""

    if event.schema == "azure-activity-log":
        combined = f"{action_l} {resource_l}"
        if any(tok in combined for tok in _AZURE_PRIV_ESC_TOKENS):
            return "priv_esc"
        if any(tok in combined for tok in _AZURE_DATA_TOKENS):
            return "data_access"
        return ""

    return ""


def score_blast_radius(
    *,
    severity: str,
    rule_id: str,
    leak_actor: str,
    leak_ip: str,
    correlated: Sequence[tuple[AuditEvent, str, str]],
) -> tuple[int, RiskGrade, tuple[str, ...]]:
    """计算 0-100 爆炸半径分数、等级与确定性证据链。

    Args:
        correlated: ``(AuditEvent, correlation_reason, signal_category)`` 列表。
    """
    evidence: list[str] = []

    # 1. 基础凭证敏感度（0-35）
    base = _BASE_BY_SEVERITY.get(severity.lower(), 10)
    actor_l = leak_actor.lower()
    rule_l = rule_id.lower()
    if "root" in actor_l or "cluster-admin" in actor_l or "private-key" in rule_l:
        base = min(35, base + 5)
        evidence.append(f"high-privilege-credential(+5,base={base})")
    else:
        evidence.append(f"base-severity:{severity.lower()}({base})")

    # 2. 提权与持久化（0-35）
    priv_actions = sorted({ev.action for ev, _r, sig in correlated if sig == "priv_esc"})
    priv_score = 0
    if priv_actions:
        priv_score = min(35, 28 + 5 * (len(priv_actions) - 1))
        evidence.append(f"priv-esc:{','.join(priv_actions[:4])}(+{priv_score})")

    # 3. 敏感数据访问（0-20）
    data_actions = sorted({ev.action for ev, _r, sig in correlated if sig == "data_access"})
    data_score = 0
    if data_actions:
        data_score = min(20, 16 + 4 * (len(data_actions) - 1))
        evidence.append(f"data-access:{','.join(data_actions[:4])}(+{data_score})")

    # 4. 横向扩散与异常 IP（0-10）
    regions = {ev.region for ev, _, _ in correlated if ev.region}
    accounts = {ev.account for ev, _, _ in correlated if ev.account}
    namespaces = {ev.namespace for ev, _, _ in correlated if ev.namespace}
    anomalous_ips = {
        ev.source_ip
        for ev, _, _ in correlated
        if ev.source_ip and leak_ip and ev.source_ip != leak_ip
    }
    breadth_score = 0
    if len(regions) > 1:
        breadth_score += 2
        evidence.append(f"multi-region:{len(regions)}(+2)")
    if len(accounts) > 1:
        breadth_score += 2
        evidence.append(f"multi-account:{len(accounts)}(+2)")
    if len(namespaces) > 1:
        breadth_score += 2
        evidence.append(f"multi-namespace:{len(namespaces)}(+2)")
    if anomalous_ips:
        breadth_score += 4
        evidence.append(f"anomalous-source-ip:{len(anomalous_ips)}(+4)")
    breadth_score = min(10, breadth_score)

    if not correlated:
        evidence.append("no-post-leak-audit-activity-observed")

    total = min(100, base + priv_score + data_score + breadth_score)
    return total, RiskGrade.from_score(total), tuple(evidence)
