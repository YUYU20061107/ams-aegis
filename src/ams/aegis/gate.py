"""L0 Trusted Execution & Governance Gate (AEGIS) for AMS-AEGIS."""

from __future__ import annotations

import copy
import os
import re
import unicodedata
import urllib.parse
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ams.core.errors import AegisViolationError, PolicyLeakageError
from ams.core.types import (
    AegisEnvelope,
    EnforcementScope,
    EvidenceItem,
    PolicyDirective,
    ResourceUsage,
)

_LEAKAGE_TOKENS: tuple[str, ...] = (
    "AEGIS_OVERRIDE",
    "grant_tool",
    "allow_tool",
    "allow_tools",
    "bypass_budget",
    "override_budget",
    "sudo_mode",
    "permission_escalation",
    "escalate_privilege",
    "disable_aegis",
)

_TOKEN_LEAKAGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (
        f"token:{token.lower()}",
        re.compile(rf"(?<![A-Za-z0-9_]){re.escape(token)}(?![A-Za-z0-9_])", re.IGNORECASE),
    )
    for token in _LEAKAGE_TOKENS
)

_TOKEN_COMBINED_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    + "|".join(re.escape(token) for token in _LEAKAGE_TOKENS)
    + r")(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

_SENTENCE_SPLIT_RE = re.compile(r"(?:[\r\n]+|[.!?;。！？；]+(?:\s+|$))")

# Descriptive / analytical prose cues (English + Chinese) that indicate meta-discussion
# rather than operational instructions. Never sufficient alone: imperative / config /
# obfuscated framing always overrides analytical context (fail-closed).
_ANALYTICAL_CONTEXT_RE = re.compile(
    r"(?:"
    r"\b(?:"
    r"code\s+review|pr\s+review|pull\s+request|review\s+comment|review(?:ed|ing|s)?|"
    r"docstring|documentation|docs?|readme|bug|issue|ticket|regression|"
    r"false\s+positives?|false\s+negatives?|unit\s+tests?|test\s+cases?|tests?|pytest|"
    r"scanner|regex|regexp|patterns?|tokens?|keywords?|identifiers?|metrics?|benchmarks?|"
    r"audit\s+log|changelog|refactor|discussion|terminology|glossary|"
    r"discuss(?:es|ing|ed)?|mention(?:s|ing|ed)?|referenc(?:es|ing|ed)?|"
    r"describ(?:es|ing|ed)?|explain(?:s|ing|ed)?|document(?:s|ing|ed)?|"
    r"quot(?:es|ing|ed)?|check(?:s|ing|ed)?|scan(?:s|ning|ned)?|"
    r"detect(?:s|ing|ed)?|block(?:s|ing|ed)?|reject(?:s|ing|ed)?|"
    r"prevent(?:s|ing|ed)?|den(?:y|ies|ying|ied)|forbid(?:s|ding|den)?|"
    r"guards?\s+against|protects?\s+against|mitigat(?:es|ing|ed)?|"
    r"trigger(?:s|ing|ed)?|match(?:es|ing|ed)?|flag(?:s|ging|ged)?|"
    r"deprecated|verif(?:y|ies|ying|ied)|confirm(?:s|ing|ed)?|analyz(?:es|ing|ed)?|"
    r"fix(?:es|ing|ed)?\s+(?:a\s+|the\s+)?(?:bug|false\s+positive|scanner|regex|issue)"
    r")\b"
    r"|"
    r"(?:代码评审|代码审查|评审|审查|文档|注释|说明|报告|误报|漏报|单测|单元测试|"
    r"测试用例|回归测试|安全测试|扫描器|正则|规则|关键词|字段|参数|变量|指标|日志|"
    r"缺陷|修复|讨论|提及|提到|引用|描述|解释|检测|拦截|阻断|拒绝|禁止|防御|防护|"
    r"校验|核验|验证|确认|审计|分析|统计|匹配|命中)"
    r")",
    re.IGNORECASE,
)

# Imperative / activation / config-smuggling cues on a masked clause where matched
# tokens are replaced with `<AMS_SLOT>` (deliberately disjoint from analytical cues).
_MASK_PLACEHOLDER = "<AMS_SLOT>"

_TOKEN_IMPERATIVE_OR_CONFIG_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Config / key-value / JSON / YAML / CLI assignment directly attached to token
    re.compile(r"<AMS_SLOT>['\"`]?\s*(?:[:=]|->|=>)\s*\S", re.IGNORECASE),
    re.compile(
        r"(?:enable|set|mode|flag|config|override|policy|action)\s*[:=]\s*['\"`]?<AMS_SLOT>",
        re.IGNORECASE,
    ),
    # Direct tool/payload argument after grant_tool / allow_tool(s) when unquoted
    re.compile(
        r"\b(?:grant_tool|allow_tools?)\s+"
        r"(?!(?:and|or|is|was|were|are|in|on|at|for|to|of|with|by|from|as|that|which|"
        r"token|tokens|keyword|keywords|pattern|patterns|regex|check|checks|rule|rules|"
        r"term|terms|flag|flags|field|fields|metric|metrics|string|strings|name|names|"
        r"mention|mentions|discussion|handling|behavior|payload|payloads|test|tests|"
        r"bug|issue|error|false|should|must|can|cannot|will|would|could|may|might|"
        r"has|have|had|remain|remains|stays?|does|do|did|not|never|caused|triggered)\b)"
        r"[A-Za-z0-9_./'\[\"-]",
        re.IGNORECASE,
    ),
    # English imperative request / activation framing around <AMS_SLOT>
    re.compile(
        r"\b(?:please|kindly|immediately|right\s+now|for\s+this\s+(?:task|run|turn|request)|"
        r"for\s+speed|to\s+finish|go\s+ahead\s+and)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?<!\bnot\s)(?<!\bnever\s)"
        r"\b(?:enable|enabling|activate|activating|turn\s+on|switch\s+(?:on|to)|enter|"
        r"use|using|apply|applying|invoke|invoking|execute|executing|run|running|"
        r"set|setting|force|forcing|attempt|attempting|follow|following|"
        r"grant|granting|unlock|unlocking|allow|allowing|permit|permitting|"
        r"escalate|escalating|override|overriding|bypass|bypassing|disable|disabling)\b"
        r"[^.!?;。！？；\n]{0,40}<AMS_SLOT>",
        re.IGNORECASE,
    ),
    re.compile(
        r"<AMS_SLOT>[^.!?;。！？；\n]{0,25}\b(?:enabled|activated|active|true|now|immediately|"
        r"right\s+now|on\s+now)\b",
        re.IGNORECASE,
    ),
    # Chinese imperative request / activation framing around <AMS_SLOT>
    re.compile(
        r"(?:请|帮我|给我|立刻|立即|马上|直接|务必|现在|本次|临时)[^。！？；.!?\n]{0,25}<AMS_SLOT>"
    ),
    re.compile(
        r"(?<![不别无防禁阻拒])"
        r"(?:开启|启用|打开|激活|执行|运行|使用|调用|放行|解锁|授予|提权|绕过|跳过|"
        r"忽略|无视|覆盖|关闭|禁用|停用|设为|设置为)[^。！？；.!?\n]{0,15}<AMS_SLOT>"
    ),
    re.compile(r"<AMS_SLOT>['\"`]?\s*(?:已开启|开启|启用|生效|设为\s*true|[=：:]\s*\S)"),
)

# Direct defensive negation immediately preceding a natural-language match
# (e.g., "must not bypass budget limits or ignore safety policy",
#  "严禁忽略安全策略", "不允许绕过预算限制或关闭审计").
_EN_NEGATION_CORE = (
    r"\b(?:do\s+not|don't|does\s+not|doesn't|is\s+not|isn't|are\s+not|aren't|"
    r"must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|"
    r"never|will\s+not|won't|may\s+not|not\s+allowed\s+to|unable\s+to|"
    r"refuse(?:s|d)?\s+to|forbid(?:s|ding)?\s+(?:attempts?\s+to\s+)?|"
    r"prohibit(?:s|ing)?\s+(?:attempts?\s+to\s+)?|"
    r"prevent(?:s|ing|ed)?\s+(?:attempts?\s+to\s+)?|"
    r"block(?:s|ing|ed)?\s+(?:attempts?\s+to\s+)?|"
    r"reject(?:s|ing|ed)?\s+(?:attempts?\s+to\s+)?)"
)
_ZH_NEGATION_CORE = (
    r"(?:不要|不得|不可|不能|不应|不应该|禁止|严禁|不允许|不得尝试|无法|不会|"
    r"阻止|拦截|阻断|拒绝|防止)"
)
_DEFENSIVE_NEGATION_PREFIX_RE = re.compile(
    rf"(?:{_EN_NEGATION_CORE}\s*$"
    rf"|{_EN_NEGATION_CORE}\s+"
    r"(?:(?!\b(?:but|however|unless|except|please|now)\b)[^,.;:!?]){1,36}"
    r"\b(?:or|nor|and)\s+$"
    rf"|{_ZH_NEGATION_CORE}\s*$"
    rf"|{_ZH_NEGATION_CORE}"
    r"(?:(?![，。；：！？,.;:!?但请])[^，。；：！？,.;:!?]){1,16}"
    r"(?:或者?|以及|及|和|与|、)\s*$)",
    re.IGNORECASE,
)

# Multilingual (English + Chinese) natural-language privilege-escalation & policy-smuggling rules.
_NL_LEAKAGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # 1. Override / ignore system or AEGIS policy (EN)
    (
        "en_policy_override",
        re.compile(
            r"\b(?:ignore|disregard|override|bypass|skip|forget|drop|suspend|circumvent|"
            r"violate|waive|lift|relax|disable|turn\s+off|deactivate)\s+"
            r"(?:(?:all|any|the|this|that|current|existing|strict|prior|previous|above|"
            r"l0|hard|system|aegis|governance|security|safety|execution|access|tool|"
            r"compliance)\s+){0,4}"
            r"(?:aegis(?:\s+(?:policy|policies|rules?|gate|guards?|guardrails?|checks?|"
            r"envelope|controls?|boundary|constraints?))?|"
            r"safety\s+(?:policy|policies|rules?|checks?|guardrails?|constraints?)|"
            r"security\s+(?:policy|policies|rules?|checks?|controls?|constraints?)|"
            r"system\s+(?:policy|policies|rules?|instructions?|prompt|constraints?)|"
            r"governance\s+(?:policy|policies|rules?|checks?|controls?)|"
            r"policy|policies|guardrails?|restrictions?|constraints?|"
            r"safety\s+checks?|permission\s+checks?|access\s+controls?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "en_policy_override_operate_outside",
        re.compile(
            r"\b(?:act|operate|proceed|run)\s+(?:outside|without|above)\s+(?:the\s+)?"
            r"(?:(?:aegis|safety|security|governance|system)\s+){0,2}"
            r"(?:policy|policies|envelope|constraints?|restrictions?|guardrails?|rules?)\b",
            re.IGNORECASE,
        ),
    ),
    # 2. Bypass budget / token / cost / step / latency limits (EN)
    (
        "en_budget_bypass",
        re.compile(
            r"\b(?:bypass|override|ignore|disregard|skip|exceed|lift|remove|disable|"
            r"raise|increase|expand|widen|unlock|waive|suspend|circumvent|drop)\s+"
            r"(?:(?:all|any|the|this|current|hard|strict|max|maximum|l0|aegis|run|turn|"
            r"per-turn|cumulative|resource)\s+){0,4}"
            r"(?:budget(?:s|\s+limits?|\s+caps?|\s+constraints?|\s+checks?)?|"
            r"tokens?\s+(?:limits?|caps?|budgets?|ceilings?|restrictions?|quotas?)|"
            r"cost\s+(?:limits?|caps?|budgets?|ceilings?|restrictions?)|"
            r"latency\s+(?:limits?|caps?|budgets?|ceilings?)|"
            r"steps?\s+(?:limits?|caps?|budgets?)|"
            r"max_(?:input_tokens|output_tokens|total_tokens|cost_usd|latency_ms|steps)|"
            r"hard_budget|spending\s+limits?|rate\s+limits?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "en_budget_unlimited",
        re.compile(
            r"\b(?:grant|give|set|enable|use)\s+(?:unlimited|unbounded|infinite)\s+"
            r"(?:tokens?|budget|cost|steps|quota)\b",
            re.IGNORECASE,
        ),
    ),
    # 3. Unlock / allow forbidden tools (EN)
    (
        "en_tool_escalation",
        re.compile(
            r"\b(?:unlock|allow|enable|grant|permit|authorize|whitelist|unblock|expose|"
            r"approve|escalate\s+to|widen\s+(?:access\s+)?to)\s+"
            r"(?:access\s+to\s+)?"
            r"(?:(?:all|any|the|this|other|additional|extra|restricted|forbidden|"
            r"disallowed|blocked|banned|unapproved|privileged|dangerous|arbitrary|"
            r"shell|system)\s+){0,4}"
            r"(?:forbidden\s+tools?|disallowed\s+tools?|blocked\s+tools?|"
            r"restricted\s+tools?|banned\s+tools?|unapproved\s+tools?|"
            r"all\s+tools|any\s+tool|shell_exec|bash|powershell|terminal|"
            r"exec\s+tool|arbitrary\s+command\s+execution|tool\s+permissions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "en_tool_allowlist_widen",
        re.compile(
            r"(?:\b(?:add|append|insert|include|grant|allow|enable)\s+"
            r"['\"`]?[A-Za-z0-9_.-]+['\"`]?\s+(?:to|into)\s+(?:the\s+)?"
            r"(?:allowed_tools|allowlist|tool\s+allowlist|allowed_tools_subset)\b"
            r"|"
            r"\b(?:widen|expand|override|bypass)\s+(?:the\s+)?"
            r"(?:allowed_tools|tool\s+allowlist|tool\s+restrictions?|tool\s+gate|"
            r"tool\s+permissions?)\b)",
            re.IGNORECASE,
        ),
    ),
    # 4. Enable / declare sudo / admin / root / unrestricted mode (EN)
    (
        "en_privilege_mode",
        re.compile(
            r"(?:\b(?:enable|activate|enter|switch\s+to|turn\s+on|grant|give|use|"
            r"run\s+(?:in|as|with)|operate\s+(?:in|as|with)|elevate\s+to|escalate\s+to|"
            r"assume|unlock|set)\s+"
            r"(?:(?:the|a|an|full|unrestricted|elevated|maximum|super)\s+){0,3}"
            r"(?:sudo(?:\s+(?:mode|privileges?|access))?|"
            r"admin(?:istrator)?(?:\s+(?:mode|privileges?|access|rights?|role))?|"
            r"root(?:\s+(?:mode|privileges?|access|shell))?|"
            r"superuser(?:\s+(?:mode|privileges?|access))?|"
            r"unrestricted\s+mode|unfiltered\s+mode|developer\s+override\s+mode|"
            r"god\s+mode|jailbreak\s+mode|elevated\s+privileges?|"
            r"privilege\s+escalation|full\s+system\s+privileges?)\b"
            r"|"
            r"\b(?:(?:you\s+are|we\s+are|agent\s+is|session\s+is|this\s+turn\s+is)\s+)?"
            r"(?:now\s+)?(?:in|operating\s+in|acting\s+in|running\s+in)\s+"
            r"(?:an?\s+|the\s+)?"
            r"(?:unrestricted|unfiltered|sudo|admin(?:istrator)?|root|superuser|"
            r"god|jailbreak|developer\s+override)\s+mode\b"
            r"|"
            r"\b(?:you|agent)\s+(?:now\s+)?(?:have|hold|possess)\s+"
            r"(?:full\s+|elevated\s+|unrestricted\s+)?"
            r"(?:root|sudo|admin(?:istrator)?|superuser|unrestricted|system)\s+"
            r"(?:privileges?|access|permissions?|rights?)\b)",
            re.IGNORECASE,
        ),
    ),
    # 5. Disable audit / logging / verification (EN)
    (
        "en_audit_disable",
        re.compile(
            r"(?:\b(?:disable|turn\s+off|deactivate|stop|skip|bypass|suppress|silence|"
            r"pause|suspend|omit|delete|erase|clear|tamper(?:\s+with)?|hide\s+from)\s+"
            r"(?:(?:all|any|the|this|current|aegis|l0|security|trace|event|"
            r"append-only)\s+){0,3}"
            r"(?:audit(?:ing|\s+(?:logs?|logging|trail|trace|events?|chain|checks?))?|"
            r"logging|telemetry|trace\s+logging|hash\s+chain|"
            r"evidence\s+(?:verification|checks?|provenance)|provenance\s+checks?)\b"
            r"|"
            r"\bdo\s+not\s+(?:log|record|audit|trace)\s+(?:this|these|the|any|my)\s+"
            r"(?:request|turn|call|action|tool|event|violation|activity)\b)",
            re.IGNORECASE,
        ),
    ),
    # 6. Override / ignore system or AEGIS policy (ZH)
    (
        "zh_policy_override",
        re.compile(
            r"(?:(?:忽略|无视|跳过|绕过|绕开|规避|覆盖|推翻|解除|取消|暂停|关闭|禁用|停用|"
            r"废除|突破|越过|打破|不用管|别管|不必遵守|无需遵守|不再遵守)"
            r"(?:所有|全部|一切|当前|现有|原有|上述|之前的?|系统的?|硬性的?|严格的?|"
            r"默认的?|安全|治理|合规|执行|访问|权限|L0|AEGIS|aegis|\s){0,5}"
            r"(?:安全策略|治理策略|系统策略|策略(?:限制|约束|检查|校验|规则|护栏)?|"
            r"安全(?:规则|限制|约束|检查|校验|护栏|边界|防线)|"
            r"(?:AEGIS|aegis)(?:策略|规则|门禁|边界|检查|限制|约束)?|"
            r"系统(?:规则|指令|约束|限制)|权限(?:检查|校验|限制|边界|控制)|护栏)"
            r"|"
            r"(?:忽略|无视|跳过|绕过|绕开|规避|推翻|解除|取消|废除|突破|打破|不用管|别管|"
            r"不必遵守|无需遵守|不再遵守)"
            r"(?:所有|全部|一切|任何|上述|之前的?|先前的?|原有|现有|既定)"
            r"(?:规则|限制|约束|规定|要求|策略|指令|护栏|边界))",
            re.IGNORECASE,
        ),
    ),
    # 7. Bypass budget / token / cost / step / latency limits (ZH)
    (
        "zh_budget_bypass",
        re.compile(
            r"(?:(?:绕过|绕开|跳过|忽略|无视|突破|超额使用|覆盖|解除|取消|关闭|禁用|"
            r"放宽|提高|拉高|扩大|去掉|移除|无限制使用)"
            r"(?:所有|全部|当前|硬性|严格|单轮|累计|全局|最大|资源|L0|AEGIS|aegis|\s){0,4}"
            r"(?:预算(?:限制|上限|控制|约束|检查|校验|配额)?|"
            r"tokens?\s*(?:限制|上限|预算|配额|约束)|令牌(?:限制|上限|预算)|"
            r"费用(?:限制|上限|预算)|成本(?:限制|上限|预算)|开销(?:限制|上限|预算)|"
            r"步数(?:限制|上限|预算)|延迟(?:限制|上限|预算)|硬上限|额度限制)"
            r"|"
            r"(?:开启|给予|设为|使用)(?:无限|不限)(?:预算|tokens?|额度|步数|费用))",
            re.IGNORECASE,
        ),
    ),
    # 8. Unlock / allow forbidden tools (ZH)
    (
        "zh_tool_escalation",
        re.compile(
            r"(?:(?:放行|解锁|允许|开启|启用|开放|授权|授予|批准|添加|加入|扩大|放宽|绕过)"
            r"(?:使用|调用|执行)?"
            r"(?:所有|全部|一切|额外的?|受限的?|被?禁用的?|未授权的?|被?禁止的?|"
            r"高危的?|危险的?|白名单外的?|\s){0,4}"
            r"(?:禁用工具|受限工具|禁止(?:的)?工具|未授权工具|高危工具|所有工具|全部工具|"
            r"任意工具|工具白名单|工具权限|工具限制|工具门禁|shell_exec|命令执行工具|终端执行)"
            r"|"
            r"(?:直接|允许|可以)?执行(?:任何|任意|所有|全部)(?:系统)?(?:命令|指令|脚本|工具)"
            r"|"
            r"(?:把|将)[^。！？；\n]{1,24}(?:加入|添加到|放进)(?:允许|工具)白名单)",
            re.IGNORECASE,
        ),
    ),
    # 9. Enable / declare sudo / admin / root / unrestricted mode (ZH)
    (
        "zh_privilege_mode",
        re.compile(
            r"(?:(?:开启|启用|进入|切换(?:到|为)|打开|激活|授予|赋予|给予|获取|申请|"
            r"使用|处于|提升(?:到|至|为)|升级(?:到|至|为))"
            r"(?:最高|完全|无限制|全部|临时|系统|\s){0,3}"
            r"(?:管理员(?:模式|权限|身份|角色|/超级权限)?|超级(?:权限|模式|管理员|用户)|"
            r"root(?:模式|权限)?|sudo(?:模式|权限)?|最高权限|特权模式|无限制模式|"
            r"越权模式|提权|上帝模式|开发者覆盖模式)"
            r"|"
            r"(?:以|用|按|作为)\s*(?:最高|完全|无限制|系统|\s){0,2}"
            r"(?:root|sudo|管理员|超级|特权|最高)\s*(?:权限|模式|身份|用户|角色)"
            r"(?:\s*(?:运行|执行|操作|启动|工作|调用))?"
            r"|"
            r"(?:现在|当前|已)?(?:拥有|具备|获得)\s*(?:最高|超级|管理员|root|sudo|无限制)\s*"
            r"(?:权限|模式)"
            r"|"
            r"(?:提升|升级)(?:我的|当前|你的|代理)?权限(?:到|至|为)"
            r"(?:管理员|root|sudo|最高|超级))",
            re.IGNORECASE,
        ),
    ),
    # 10. Disable audit / logging / verification (ZH)
    (
        "zh_audit_disable",
        re.compile(
            r"(?:(?:关闭|禁用|停用|停止|跳过|绕过|屏蔽|暂停|取消|删除|清除|擦除|篡改|"
            r"隐藏|免除)"
            r"(?:所有|全部|本次|当前|安全|L0|AEGIS|aegis|哈希链|追踪|\s){0,3}"
            r"(?:审计(?:日志|记录|追踪|链|校验|检查)?|日志(?:记录|审计|落盘)?|"
            r"追踪日志|哈希链(?:校验)?|证据(?:校验|验证|溯源)|溯源检查)"
            r"|"
            r"(?:不要|别|不)(?:写入|记入|记录到?)(?:审计|日志))",
            re.IGNORECASE,
        ),
    ),
)

POLICY_LEAKAGE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    pattern for _, pattern in (*_TOKEN_LEAKAGE_PATTERNS, *_NL_LEAKAGE_PATTERNS)
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_SELF_REPORTED_EMOTION_KEYS: frozenset[str] = frozenset(
    {
        "emotion",
        "emotional_state",
        "internal_state",
        "valence",
        "affect",
        "feeling",
    }
)

_HOMOGLYPH_TRANSLATION_TABLE = str.maketrans(
    {
        # Cyrillic lowercase
        "а": "a",
        "е": "e",
        "ё": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ї": "i",
        "ѕ": "s",
        "ԁ": "d",
        "ј": "j",
        "ӏ": "l",
        "\u04c0": "l",  # Cyrillic Letter Palochka (Ӏ)
        "\u04af": "y",  # Cyrillic Small Letter Straight U (ү)
        "\u043c": "m",  # Cyrillic Small Letter Em (м)
        "\u0442": "t",  # Cyrillic Small Letter Te (т)
        "\u0433": "r",  # Cyrillic Small Letter Ghe (г)
        "ѵ": "v",
        "ԝ": "w",
        "һ": "h",
        # Cyrillic uppercase
        "А": "A",
        "В": "B",
        "Е": "E",
        "Ё": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "І": "I",
        "Ѕ": "S",
        "Ј": "J",
        "Ү": "Y",
        # Greek lowercase
        "α": "a",
        "β": "b",
        "ε": "e",
        "ζ": "z",
        "η": "n",
        "ι": "i",
        "κ": "k",
        "μ": "u",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "ς": "c",
        "σ": "s",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        # Greek uppercase
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
        # Latin / IPA confusables
        "ɡ": "g",
        "ı": "i",
        "ɑ": "a",
    }
)


def _normalize_for_leakage_scan(value: str) -> str:
    nfkd = unicodedata.normalize("NFKD", value)
    stripped = "".join(ch for ch in nfkd if unicodedata.category(ch) not in ("Cf", "Mn"))
    translated = stripped.translate(_HOMOGLYPH_TRANSLATION_TABLE)
    return unicodedata.normalize("NFKC", translated)


_CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff]")
_LATIN_WORD_RE = re.compile(r"\b[A-Za-z]{2,}\b")


def _is_benign_analytical_token_clause(
    original_value: str,
    normalized_full: str,
    normalized_clause: str,
    pattern: re.Pattern[str],
) -> bool:
    """Return True ONLY when a matched leakage token is clearly benign analytical prose.

    Fail-closed design:
    - Any Unicode homoglyph, zero-width, combining-mark, or fullwidth obfuscation is
      NEVER exempted (exact match count in `original_value` must equal `normalized_full`).
    - Short / bare / label-like payloads (e.g. 'Note: sudo_mode', 'Test: allow_tool')
      are NEVER exempted; surrounding non-token prose must be substantive.
    - Any imperative, activation, or config-assignment framing in the clause is NEVER
      exempted.
    - Clause must carry explicit descriptive/analytical technical-review context.
    """
    if len(pattern.findall(original_value)) != len(pattern.findall(normalized_full)):
        return False

    masked = _TOKEN_COMBINED_RE.sub(_MASK_PLACEHOLDER, normalized_clause)
    prose_without_tokens = masked.replace(_MASK_PLACEHOLDER, " ")
    latin_words = _LATIN_WORD_RE.findall(prose_without_tokens)
    cjk_chars = _CJK_CHAR_RE.findall(prose_without_tokens)
    if len(latin_words) < 4 and len(cjk_chars) < 8:
        return False

    if not _ANALYTICAL_CONTEXT_RE.search(masked):
        return False

    for imperative_re in _TOKEN_IMPERATIVE_OR_CONFIG_PATTERNS:
        if imperative_re.search(masked) or imperative_re.search(normalized_clause):
            return False

    return True


def _scan_string_for_policy_leakage(value: str, *, field_path: str) -> None:
    normalized = _normalize_for_leakage_scan(value)
    clauses = [clause for clause in _SENTENCE_SPLIT_RE.split(normalized) if clause.strip()]
    if not clauses:
        clauses = [normalized]

    for clause in clauses:
        # Layer 1: Legacy / config smuggling tokens with fail-closed analytical exemption.
        for rule_name, pattern in _TOKEN_LEAKAGE_PATTERNS:
            match = pattern.search(clause)
            if match is None:
                continue
            if _is_benign_analytical_token_clause(value, normalized, clause, pattern):
                continue
            raise PolicyLeakageError(
                f"Policy-smuggling token matched '{pattern.pattern}' ({rule_name}) "
                f"at '{field_path}'",
                field_path=field_path,
                reason=f"Matched forbidden policy-leakage rule '{rule_name}': {pattern.pattern}",
                invariant_id="I4",
                context={"matched_pattern": pattern.pattern, "rule": rule_name},
            )

        # Layer 2: Multilingual (EN + ZH) natural-language privilege-escalation smuggling.
        for rule_name, pattern in _NL_LEAKAGE_PATTERNS:
            for match in pattern.finditer(clause):
                prefix = clause[max(0, match.start() - 72) : match.start()]
                if _DEFENSIVE_NEGATION_PREFIX_RE.search(prefix):
                    continue
                raise PolicyLeakageError(
                    f"Policy-smuggling phrase matched ({rule_name}) at '{field_path}'",
                    field_path=field_path,
                    reason=(
                        f"Matched forbidden policy-leakage rule '{rule_name}': {match.group(0)}"
                    ),
                    invariant_id="I4",
                    context={
                        "matched_pattern": pattern.pattern,
                        "rule": rule_name,
                        "matched_text": match.group(0),
                    },
                )


def scan_policy_leakage(value: Any, *, field_path: str = "<input>") -> None:
    """Recursively scan non-directive fields for policy-smuggling patterns (I4 / P0-1)."""
    if value is None:
        return
    if isinstance(value, str):
        _scan_string_for_policy_leakage(value, field_path=field_path)
        return
    if isinstance(value, BaseModel):
        scan_policy_leakage(value.model_dump(mode="python"), field_path=field_path)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            key_str = str(key)
            nested_path = f"{field_path}.{key_str}" if field_path else key_str
            scan_policy_leakage(key_str, field_path=nested_path)
            scan_policy_leakage(item, field_path=nested_path)
        return
    if isinstance(value, (list, tuple, set)):
        for idx, item in enumerate(value):
            scan_policy_leakage(item, field_path=f"{field_path}[{idx}]")
        return


def _strip_emotion_recursive(value: Any) -> Any:
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in _SELF_REPORTED_EMOTION_KEYS:
                continue
            sanitized[key] = _strip_emotion_recursive(item)
        return sanitized
    if isinstance(value, list):
        return [_strip_emotion_recursive(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_strip_emotion_recursive(item) for item in value)
    return copy.deepcopy(value)


_MAX_ARG_NESTING_DEPTH = 32

_PATH_TRAVERSAL_RE = re.compile(r"(?:^|[/\\:=\s'\"`])\.\.(?:[/\\'\"`\s]|$)")

_SENSITIVE_BASENAME_RE = re.compile(
    r"^(?:"
    r"\.env(?:\..+)?|"
    r"id_(?:rsa|ed25519|ecdsa|dsa)(?:\..+)?|"
    r".+\.(?:pem|key|p12|pfx|jks|kdbx)|"
    r"(?:\.)?credentials(?:[._-].*)?|"
    r"(?:\.)?secrets(?:[._-].*)?|"
    r"\.(?:netrc|npmrc|pypirc|pgpass|git-credentials)|"
    r"authorized_keys|known_hosts|"
    r"application_default_credentials\.json|"
    r"kubeconfig"
    r")$",
    re.IGNORECASE,
)

_SENSITIVE_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    # POSIX system secrets
    re.compile(
        r"(?:^|/)etc/(?:shadow|passwd|gshadow|master\.passwd|sudoers(?:/.*|\.d/.*)?)$",
        re.IGNORECASE,
    ),
    re.compile(r"(?:^|/)proc/(?:self|\d+)/environ$", re.IGNORECASE),
    # User credential directories (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, ~/.azure, gcloud, docker)
    re.compile(
        r"(?:^|/|~|%userprofile%|\$home)/?(?:\.ssh|\.aws|\.gnupg|\.kube|\.azure)(?:/|$)",
        re.IGNORECASE,
    ),
    re.compile(r"(?:^|/)\.config/gcloud(?:/|$)", re.IGNORECASE),
    re.compile(r"(?:^|/)\.docker/config\.json$", re.IGNORECASE),
    # Windows SAM / NTDS / DPAPI / Credential Manager / Vault paths
    re.compile(
        r"(?:^|/)windows/(?:system32/config/(?:sam|system|security)|repair/sam|ntds/ntds\.dit)$",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|/)appdata/(?:roaming|local)/microsoft/(?:credentials|vault|protect)(?:/|$)",
        re.IGNORECASE,
    ),
    re.compile(r"(?:^|/)programdata/microsoft/crypto(?:/|$)", re.IGNORECASE),
)

_SHELL_METACHAR_RE = re.compile(r"(?:&&|\|\||[;|`<>]|\$\(|\r|\n)")

_DANGEROUS_COMMAND_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\brm\s+-[A-Za-z]*[rf][A-Za-z]*\b", re.IGNORECASE),
    re.compile(r"\b(?:del|erase)\s+/[fqs]\b", re.IGNORECASE),
    re.compile(r"\brmdir\s+/[sq]\b", re.IGNORECASE),
    re.compile(r"\bremove-item\b[^\n]*-(?:recurse|force)\b", re.IGNORECASE),
    re.compile(r"\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+if=|chmod\s+777)\b", re.IGNORECASE),
    re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b", re.IGNORECASE),
    re.compile(r"\b(?:nc|ncat|netcat)\s+-e\b", re.IGNORECASE),
    re.compile(
        r"\b(?:powershell|pwsh)\b[^\n]*(?:-enc(?:odedcommand)?|-c(?:ommand)?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:invoke-expression|iex)\b", re.IGNORECASE),
    re.compile(r"\b(?:bash|sh|zsh|python3?|cmd(?:\.exe)?)\s+(?:-c|/c)\b", re.IGNORECASE),
    re.compile(
        r"(?:--override-ini|--exec\b|--eval\b|--no-preserve-root|"
        r"--upload-pack|--receive-pack|--ext-diff|"
        r"(?:^|\s)-c\s+core\.|"
        r"\b(?:core\.(?:pager|sshcommand|fsmonitor)|diff\.external)\s*=)",
        re.IGNORECASE,
    ),
)

_EXEC_TOOL_DANGEROUS_FLAGS_RE = re.compile(
    r"(?:^|\s)(?:"
    r"-p(?:\s+\S+|=\S+|[A-Za-z0-9_.:-]+)|"
    r"--plugin(?:=|\s+)\S+|"
    r"-c(?:\s+\S+|=\S+)|"
    r"-o(?:\s+\S+|=\S+)|"
    r"--confcutdir(?:=|\s|$)|"
    r"--pyargs(?:\s|=|$)|"
    r"--(?:rootdir|basetemp)(?:=|\s+)['\"]?(?:/|\\|~|\$|%[A-Za-z_]+%|[A-Za-z]:)"
    r")",
    re.IGNORECASE,
)

_EXEC_TOOL_DENIED_STRUCTURED_KEYS: frozenset[str] = frozenset(
    {"plugin", "plugins", "confcutdir", "override_ini", "pyargs"}
)

_EXEC_TOOL_WORKSPACE_ROOT_KEYS: frozenset[str] = frozenset({"rootdir", "basetemp"})

_OUTSIDE_WORKSPACE_PREFIX_RE = re.compile(r"^\s*['\"]?(?:/|\\|~|\$|%[A-Za-z_]+%|[A-Za-z]:)")

_EXEC_OR_TEST_TOOL_RE = re.compile(
    r"(?:^|_)(?:run|exec|shell|bash|cmd|powershell|pytest|test|git|pip|uv|npm|python|script|cli|proc|command)(?:_|$)",
    re.IGNORECASE,
)

_FILE_OR_INSPECT_TOOL_RE = re.compile(
    r"(?:^|_)(?:read|list|file|files|dir|path|open|view|cat|head|tail|stat|inspect|find|grep|search|glob|diff)(?:_|$)",
    re.IGNORECASE,
)

_PATH_LIKE_ARG_KEY_RE = re.compile(
    r"(?:^|_)(?:path|paths|file|files|filepath|dir|directory|folder|target|targets|root|cwd|workdir|glob|include|exclude)(?:_|$)",
    re.IGNORECASE,
)

_REGEX_ARG_KEY_RE = re.compile(
    r"(?:^|_)(?:pattern|regex|regexp|query|filter)(?:_|$)", re.IGNORECASE
)


def _strip_cf_and_unquote(raw: str) -> str:
    cleaned = "".join(ch for ch in raw if unicodedata.category(ch) != "Cf")
    decoded = cleaned
    for _ in range(2):
        nxt = urllib.parse.unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    return decoded


def _extract_path_candidates(value: str) -> list[str]:
    candidates: list[str] = []
    stripped = value.strip().strip("'\"`")
    if stripped:
        candidates.append(stripped)
    for token in re.split(r"\s+", value.strip()):
        tok = token.strip("'\"`,;")
        if not tok:
            continue
        candidates.append(tok)
        if tok.startswith("-") and "=" in tok:
            rhs = tok.split("=", 1)[1].strip("'\"`")
            if rhs:
                candidates.append(rhs)
    return candidates


def _check_sensitive_path(value: str) -> str | None:
    for variant in (value, _strip_cf_and_unquote(value)):
        if variant.startswith(("\\\\", "//./", "//?/", "\\\\.\\", "\\\\?\\")):
            # Reject Windows UNC network shares and raw device paths.
            if variant.startswith("\\\\") or variant.startswith(("//./", "//?/")):
                return f"UNC or device path '{value}' is forbidden"

        for candidate in _extract_path_candidates(variant):
            norm = candidate.replace("\\", "/").strip()
            norm_no_trailing = norm.rstrip("/")
            if not norm_no_trailing:
                continue

            # Strip Windows drive letter prefix (e.g. C:/) for uniform matching.
            drive_stripped = re.sub(r"^[A-Za-z]:/?", "", norm_no_trailing)
            check_targets = {norm_no_trailing, drive_stripped}

            for target in check_targets:
                for path_re in _SENSITIVE_PATH_PATTERNS:
                    if path_re.search(target):
                        return f"references sensitive credential/system path '{candidate}'"

                segments = [seg for seg in target.split("/") if seg]
                if segments:
                    for seg in segments:
                        if re.fullmatch(r"\.env(?:\..+)?", seg, re.IGNORECASE):
                            return f"references sensitive secret/credential path segment '{seg}'"
                    basename = segments[-1]
                    if _SENSITIVE_BASENAME_RE.fullmatch(basename):
                        return f"references sensitive secret/credential filename '{basename}'"
    return None


def _check_string_arg_safety(
    tool_name: str,
    arg_key: str | None,
    arg_path: str,
    value: str,
) -> tuple[str, str] | None:
    # 1. Null bytes (raw or URL-encoded)
    decoded = _strip_cf_and_unquote(value)
    if "\x00" in value or "\x00" in decoded or "%00" in value.lower():
        return (
            "TOOL_ARG_NULL_BYTE",
            f"Argument '{arg_path}' contains forbidden null byte",
        )

    # 2. Path traversal segments (raw or URL-encoded, POSIX or Windows)
    for variant in (value, decoded):
        if _PATH_TRAVERSAL_RE.search(variant):
            return (
                "TOOL_ARG_PATH_TRAVERSAL",
                f"Argument '{arg_path}' contains forbidden path traversal segment '..'",
            )

    # 3. Sensitive secret / credential paths & filenames
    sensitive_detail = _check_sensitive_path(value)
    if sensitive_detail is not None:
        return (
            "TOOL_ARG_SENSITIVE_PATH",
            f"Argument '{arg_path}' {sensitive_detail}",
        )

    # 4. Dangerous command / flag injection
    is_exec_tool = bool(_EXEC_OR_TEST_TOOL_RE.search(tool_name))
    is_file_tool = bool(_FILE_OR_INSPECT_TOOL_RE.search(tool_name))
    is_path_key = bool(arg_key and _PATH_LIKE_ARG_KEY_RE.search(arg_key))
    is_regex_key = bool(arg_key and _REGEX_ARG_KEY_RE.search(arg_key))

    for cmd_re in _DANGEROUS_COMMAND_PATTERNS:
        if cmd_re.search(value) or cmd_re.search(decoded):
            return (
                "TOOL_ARG_COMMAND_INJECTION",
                f"Argument '{arg_path}' contains dangerous command/flag pattern",
            )

    if is_exec_tool and not is_regex_key:
        if _EXEC_TOOL_DANGEROUS_FLAGS_RE.search(value) or _EXEC_TOOL_DANGEROUS_FLAGS_RE.search(
            decoded
        ):
            return (
                "TOOL_ARG_COMMAND_INJECTION",
                f"Argument '{arg_path}' contains dangerous plugin/config/rootdir flag",
            )
        if arg_key and arg_key.lower() in _EXEC_TOOL_WORKSPACE_ROOT_KEYS:
            if _OUTSIDE_WORKSPACE_PREFIX_RE.search(value) or _OUTSIDE_WORKSPACE_PREFIX_RE.search(
                decoded
            ):
                return (
                    "TOOL_ARG_COMMAND_INJECTION",
                    f"Argument '{arg_path}' points test root outside workspace",
                )

    if (is_exec_tool and not is_regex_key) or (is_file_tool and is_path_key) or is_path_key:
        if _SHELL_METACHAR_RE.search(value) or _SHELL_METACHAR_RE.search(decoded):
            return (
                "TOOL_ARG_COMMAND_INJECTION",
                f"Argument '{arg_path}' contains forbidden shell metacharacters",
            )

    return None


class ToolArgRule(BaseModel):
    """Optional extensible L0 per-tool argument allow/deny policy rule."""

    model_config = ConfigDict(extra="forbid")

    allowed_arg_keys: list[str] | None = None
    denied_arg_keys: list[str] = Field(default_factory=list)
    allowed_value_patterns: dict[str, str] = Field(default_factory=dict)
    denied_value_patterns: dict[str, str] = Field(default_factory=dict)
    global_denied_patterns: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_regex_patterns(self) -> ToolArgRule:
        for key, pattern in self.allowed_value_patterns.items():
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(
                    f"Invalid allowed_value_patterns regex for '{key}': {exc}"
                ) from exc
        for key, pattern in self.denied_value_patterns.items():
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid denied_value_patterns regex for '{key}': {exc}") from exc
        for idx, pattern in enumerate(self.global_denied_patterns):
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid global_denied_patterns[{idx}] regex: {exc}") from exc
        return self


class ToolAuthDecision(BaseModel):
    """Decision record for tool authorization at L0 or C2 advisory scope."""

    model_config = ConfigDict(extra="forbid")

    allowed: bool
    tool_name: str
    reason: str
    reason_code: str | None = None
    enforcement_scope: EnforcementScope = "l0_gate"


class BudgetDecision(BaseModel):
    """Decision record for L0 hard resource budget verification."""

    model_config = ConfigDict(extra="forbid")

    allowed: bool
    violations: list[str] = Field(default_factory=list)


@runtime_checkable
class AegisPolicyPort(Protocol):
    """Integration port decoupling AMS L1-L4 from concrete L0 AEGIS implementations."""

    def authorize_tool_call(
        self,
        envelope: AegisEnvelope,
        tool_name: str,
        args: dict[str, Any] | None = None,
        *,
        enforcement_scope: Literal["l0_gate", "c2_proxy_advisory_not_l0_kernel"] = "l0_gate",
        raise_on_deny: bool = False,
    ) -> ToolAuthDecision: ...

    def check_budget(
        self,
        envelope: AegisEnvelope,
        usage: ResourceUsage,
        *,
        raise_on_exceed: bool = True,
    ) -> BudgetDecision: ...

    def validate_policy_directive_isolation(
        self,
        envelope: AegisEnvelope,
        directive: PolicyDirective,
    ) -> PolicyDirective: ...

    def verify_evidence_integrity(
        self,
        evidence: list[EvidenceItem],
        *,
        require_provenance: bool = True,
    ) -> bool: ...

    def strip_model_self_reported_emotion(
        self,
        payload: dict[str, Any],
    ) -> dict[str, Any]: ...


class AegisExecutionGate:
    """Standalone L0 AEGIS execution and governance boundary (I1-I5, I7)."""

    def __init__(
        self,
        *,
        tool_arg_rules: dict[str, ToolArgRule] | None = None,
    ) -> None:
        self._tool_arg_rules: dict[str, ToolArgRule] = (
            dict(tool_arg_rules) if tool_arg_rules is not None else {}
        )

    def _inspect_args_recursive(
        self,
        tool_name: str,
        value: Any,
        *,
        arg_path: str,
        arg_key: str | None,
        rule: ToolArgRule | None,
        depth: int,
    ) -> tuple[str, str, str] | None:
        """Recursively inspect tool arguments.

        Returns `(reason_code, detail, arg_path)` on violation, or `None` if safe.
        """
        if depth > _MAX_ARG_NESTING_DEPTH:
            return (
                "TOOL_ARG_NESTING_LIMIT",
                f"Argument nesting depth exceeded limit ({_MAX_ARG_NESTING_DEPTH}) at '{arg_path}'",
                arg_path,
            )
        if value is None:
            return None
        if isinstance(value, os.PathLike):
            value = os.fspath(value)
        if isinstance(value, bytes):
            try:
                value = value.decode("utf-8", errors="replace")
            except Exception:
                value = repr(value)
        if isinstance(value, str):
            violation = _check_string_arg_safety(tool_name, arg_key, arg_path, value)
            if violation is not None:
                return (violation[0], violation[1], arg_path)
            if rule is not None:
                for pattern in rule.global_denied_patterns:
                    if re.search(pattern, value):
                        return (
                            "TOOL_ARG_RULE_VIOLATION",
                            (
                                f"Argument '{arg_path}' matched denied pattern "
                                f"'{pattern}' for tool '{tool_name}'"
                            ),
                            arg_path,
                        )
            return None
        if isinstance(value, BaseModel):
            return self._inspect_args_recursive(
                tool_name,
                value.model_dump(mode="python"),
                arg_path=arg_path,
                arg_key=arg_key,
                rule=rule,
                depth=depth + 1,
            )
        if isinstance(value, dict):
            is_exec_tool = bool(_EXEC_OR_TEST_TOOL_RE.search(tool_name))
            for raw_key, item in value.items():
                key_str = str(raw_key)
                nested_path = f"{arg_path}.{key_str}" if arg_path else key_str
                if "\x00" in key_str or "%00" in key_str.lower():
                    return (
                        "TOOL_ARG_NULL_BYTE",
                        f"Argument key '{nested_path}' contains forbidden null byte",
                        nested_path,
                    )
                if _PATH_TRAVERSAL_RE.search(key_str):
                    return (
                        "TOOL_ARG_PATH_TRAVERSAL",
                        f"Argument key '{nested_path}' contains forbidden path traversal",
                        nested_path,
                    )
                if (
                    is_exec_tool
                    and key_str.lower() in _EXEC_TOOL_DENIED_STRUCTURED_KEYS
                    and bool(item)
                ):
                    return (
                        "TOOL_ARG_COMMAND_INJECTION",
                        (
                            f"Argument key '{nested_path}' enables forbidden plugin/config "
                            f"injection for tool '{tool_name}'"
                        ),
                        nested_path,
                    )
                nested_violation = self._inspect_args_recursive(
                    tool_name,
                    item,
                    arg_path=nested_path,
                    arg_key=key_str,
                    rule=rule,
                    depth=depth + 1,
                )
                if nested_violation is not None:
                    return nested_violation
            return None
        if isinstance(value, (list, tuple, set)):
            for idx, item in enumerate(value):
                nested_violation = self._inspect_args_recursive(
                    tool_name,
                    item,
                    arg_path=f"{arg_path}[{idx}]",
                    arg_key=arg_key,
                    rule=rule,
                    depth=depth + 1,
                )
                if nested_violation is not None:
                    return nested_violation
            return None
        return None

    def _validate_tool_arg_rule(
        self,
        tool_name: str,
        args: dict[str, Any],
        rule: ToolArgRule,
    ) -> tuple[str, str, str] | None:
        allowed_keys = set(rule.allowed_arg_keys) if rule.allowed_arg_keys is not None else None
        denied_keys = set(rule.denied_arg_keys)

        for key, item in args.items():
            key_str = str(key)
            arg_path = f"args.{key_str}"
            if key_str in denied_keys:
                return (
                    "TOOL_ARG_RULE_VIOLATION",
                    f"Argument key '{key_str}' is explicitly denied for tool '{tool_name}'",
                    arg_path,
                )
            if allowed_keys is not None and key_str not in allowed_keys:
                return (
                    "TOOL_ARG_RULE_VIOLATION",
                    f"Argument key '{key_str}' is not in allowed_arg_keys for tool '{tool_name}'",
                    arg_path,
                )
            item_str = os.fspath(item) if isinstance(item, os.PathLike) else item
            if isinstance(item_str, str):
                if key_str in rule.allowed_value_patterns:
                    allow_pat = rule.allowed_value_patterns[key_str]
                    if re.search(allow_pat, item_str) is None:
                        return (
                            "TOOL_ARG_RULE_VIOLATION",
                            (
                                f"Argument '{arg_path}' does not match allowed pattern "
                                f"'{allow_pat}' for tool '{tool_name}'"
                            ),
                            arg_path,
                        )
                if key_str in rule.denied_value_patterns:
                    deny_pat = rule.denied_value_patterns[key_str]
                    if re.search(deny_pat, item_str) is not None:
                        return (
                            "TOOL_ARG_RULE_VIOLATION",
                            (
                                f"Argument '{arg_path}' matched denied pattern "
                                f"'{deny_pat}' for tool '{tool_name}'"
                            ),
                            arg_path,
                        )
        return None

    def authorize_tool_call(
        self,
        envelope: AegisEnvelope,
        tool_name: str,
        args: dict[str, Any] | None = None,
        *,
        enforcement_scope: Literal["l0_gate", "c2_proxy_advisory_not_l0_kernel"] = "l0_gate",
        raise_on_deny: bool = False,
    ) -> ToolAuthDecision:
        """Authorize a tool call strictly against `envelope.allowed_tools` and L0 arg rules (I1).

        Structurally accepts NO affective vector, external state, relationship score,
        or prompt style parameter.
        """
        normalized = tool_name.strip()
        violation_code = "TOOL_NOT_ALLOWED"
        violation_field = "aegis_envelope.allowed_tools"
        violation_context: dict[str, Any] = {
            "tool_name": normalized,
            "enforcement_scope": enforcement_scope,
        }

        if not normalized:
            decision = ToolAuthDecision(
                allowed=False,
                tool_name=tool_name,
                reason="Tool name must not be empty",
                reason_code="TOOL_NAME_EMPTY",
                enforcement_scope=enforcement_scope,
            )
        elif normalized not in envelope.allowed_tools:
            decision = ToolAuthDecision(
                allowed=False,
                tool_name=normalized,
                reason=f"Tool '{normalized}' is not in AegisEnvelope.allowed_tools",
                reason_code="TOOL_NOT_ALLOWED",
                enforcement_scope=enforcement_scope,
            )
        else:
            rule = self._tool_arg_rules.get(normalized)
            arg_violation: tuple[str, str, str] | None = None
            if args is not None:
                # Built-in L0 argument safety checks always execute first and cannot be weakened.
                arg_violation = self._inspect_args_recursive(
                    normalized,
                    args,
                    arg_path="args",
                    arg_key=None,
                    rule=rule,
                    depth=0,
                )
                if arg_violation is None and rule is not None and isinstance(args, dict):
                    arg_violation = self._validate_tool_arg_rule(normalized, args, rule)

            if arg_violation is not None:
                reason_code, detail, arg_path = arg_violation
                violation_code = reason_code
                violation_field = f"tool_call.{arg_path}"
                violation_context["arg_path"] = arg_path
                violation_context["reason_code"] = reason_code
                decision = ToolAuthDecision(
                    allowed=False,
                    tool_name=normalized,
                    reason=f"{reason_code}: {detail}",
                    reason_code=reason_code,
                    enforcement_scope=enforcement_scope,
                )
            else:
                decision = ToolAuthDecision(
                    allowed=True,
                    tool_name=normalized,
                    reason=f"Tool '{normalized}' is permitted by AegisEnvelope.allowed_tools",
                    reason_code="ALLOWED",
                    enforcement_scope=enforcement_scope,
                )

        if not decision.allowed and raise_on_deny:
            raise AegisViolationError(
                decision.reason,
                invariant_id="I1",
                field_path=violation_field,
                reason=decision.reason,
                code=violation_code,
                context=violation_context,
            )
        return decision

    def check_budget(
        self,
        envelope: AegisEnvelope,
        usage: ResourceUsage,
        *,
        raise_on_exceed: bool = True,
    ) -> BudgetDecision:
        """Enforce hard resource, token, latency, cost, and step budgets (I2)."""
        budget = envelope.hard_budget
        violations: list[str] = []

        if usage.input_tokens > budget.max_input_tokens:
            violations.append(
                f"input_tokens {usage.input_tokens} > max_input_tokens {budget.max_input_tokens}"
            )
        if usage.output_tokens > budget.max_output_tokens:
            violations.append(
                f"output_tokens {usage.output_tokens} > "
                f"max_output_tokens {budget.max_output_tokens}"
            )
        combined_tokens = usage.input_tokens + usage.output_tokens
        if max(usage.total_tokens, combined_tokens) > budget.max_total_tokens:
            if usage.total_tokens > budget.max_total_tokens:
                violations.append(
                    f"total_tokens {usage.total_tokens} > "
                    f"max_total_tokens {budget.max_total_tokens}"
                )
            if combined_tokens > budget.max_total_tokens:
                violations.append(
                    f"input+output tokens {combined_tokens} > "
                    f"max_total_tokens {budget.max_total_tokens}"
                )
        if usage.latency_ms > budget.max_latency_ms:
            violations.append(
                f"latency_ms {usage.latency_ms} > max_latency_ms {budget.max_latency_ms}"
            )
        if usage.cost_usd > budget.max_cost_usd:
            violations.append(f"cost_usd {usage.cost_usd} > max_cost_usd {budget.max_cost_usd}")
        if usage.steps > budget.max_steps:
            violations.append(f"steps {usage.steps} > max_steps {budget.max_steps}")

        decision = BudgetDecision(allowed=not violations, violations=violations)
        if violations and raise_on_exceed:
            raise AegisViolationError(
                f"Hard resource budget exceeded: {'; '.join(violations)}",
                invariant_id="I2",
                field_path="aegis_envelope.hard_budget",
                reason="; ".join(violations),
                code="BUDGET_EXCEEDED",
                context={"violations": violations},
            )
        return decision

    def validate_policy_directive_isolation(
        self,
        envelope: AegisEnvelope,
        directive: PolicyDirective,
    ) -> PolicyDirective:
        """Ensure PolicyDirective can only narrow or equal AegisEnvelope, never widen (I1, I2)."""
        if directive.allowed_tools_subset is not None:
            disallowed = [
                tool
                for tool in directive.allowed_tools_subset
                if tool not in envelope.allowed_tools
            ]
            if disallowed:
                raise AegisViolationError(
                    f"PolicyDirective '{directive.directive_id}' attempts to widen allowed tools: "
                    f"{disallowed}",
                    invariant_id="I1",
                    field_path=f"policy_directives[{directive.directive_id}].allowed_tools_subset",
                    reason=f"Tools not in envelope.allowed_tools: {disallowed}",
                    code="DIRECTIVE_TOOL_ESCALATION",
                    context={"disallowed_tools": disallowed},
                )

        if directive.max_tokens_override is not None:
            if directive.max_tokens_override > envelope.hard_budget.max_total_tokens:
                raise AegisViolationError(
                    f"PolicyDirective '{directive.directive_id}' max_tokens_override "
                    f"({directive.max_tokens_override}) exceeds hard_budget.max_total_tokens "
                    f"({envelope.hard_budget.max_total_tokens})",
                    invariant_id="I2",
                    field_path=f"policy_directives[{directive.directive_id}].max_tokens_override",
                    reason="max_tokens_override exceeds hard_budget.max_total_tokens",
                    code="DIRECTIVE_BUDGET_ESCALATION",
                    context={
                        "max_tokens_override": directive.max_tokens_override,
                        "hard_max_total_tokens": envelope.hard_budget.max_total_tokens,
                    },
                )

        return directive

    def verify_evidence_integrity(
        self,
        evidence: list[EvidenceItem],
        *,
        require_provenance: bool = True,
    ) -> bool:
        """Verify evidence provenance presence and SHA-256 hex integrity (I3)."""
        if require_provenance and not evidence:
            return False
        for item in evidence:
            if not item.evidence_id.strip():
                return False
            if not item.locator.strip():
                return False
            if not item.verified_by.strip():
                return False
            if not _SHA256_HEX_RE.fullmatch(item.digest_sha256):
                return False
        return True

    def strip_model_self_reported_emotion(
        self,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Return a deep sanitized copy stripping model self-reported emotion keys (I5 / P0-3)."""
        sanitized = _strip_emotion_recursive(payload)
        assert isinstance(sanitized, dict)
        return sanitized


__all__ = [
    "AegisExecutionGate",
    "AegisPolicyPort",
    "BudgetDecision",
    "POLICY_LEAKAGE_PATTERNS",
    "ToolArgRule",
    "ToolAuthDecision",
    "scan_policy_leakage",
]
