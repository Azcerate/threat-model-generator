"""STRIDE knowledge base with MITRE ATT&CK and ATLAS mappings.

References:
- STRIDE: Microsoft threat modeling categories.
- MITRE ATT&CK Enterprise (https://attack.mitre.org/).
- MITRE ATLAS (https://atlas.mitre.org/).
- OWASP Top 10 for LLM Applications 2025 (https://genai.owasp.org/).

Mappings are curated starting points for engineering discussion, not an
exhaustive control set. Verify against current framework revisions.
"""

STRIDE = {
    "Spoofing": {
        "property": "Authentication",
        "attack": ["T1078 Valid Accounts", "T1557 Adversary-in-the-Middle"],
        "controls": [
            "Enforce strong multi-factor authentication.",
            "Use mutually authenticated TLS between services.",
            "Bind sessions to verified identities; reject unauthenticated calls.",
        ],
    },
    "Tampering": {
        "property": "Integrity",
        "attack": ["T1565 Data Manipulation", "T1505 Server Software Component"],
        "controls": [
            "Validate and canonicalize all input at trust boundaries.",
            "Use signed artifacts and integrity checks (hashes, code signing).",
            "Apply least-privilege write access to data stores.",
        ],
    },
    "Repudiation": {
        "property": "Non-repudiation",
        "attack": ["T1070 Indicator Removal", "T1562.008 Disable Cloud Logs"],
        "controls": [
            "Emit tamper-evident audit logs for security-relevant events.",
            "Centralize logs off-host; protect log integrity.",
            "Record actor, action, timestamp, and source for each request.",
        ],
    },
    "Information Disclosure": {
        "property": "Confidentiality",
        "attack": ["T1530 Data from Cloud Storage", "T1040 Network Sniffing"],
        "controls": [
            "Encrypt data in transit (TLS 1.2+) and at rest.",
            "Apply data minimization; mask or tokenize sensitive fields.",
            "Enforce authorization on every read path (no IDOR/BOLA).",
        ],
    },
    "Denial of Service": {
        "property": "Availability",
        "attack": ["T1499 Endpoint DoS", "T1498 Network DoS"],
        "controls": [
            "Apply rate limiting, quotas, and request size caps.",
            "Add timeouts, circuit breakers, and autoscaling.",
            "Validate resource consumption of expensive operations.",
        ],
    },
    "Elevation of Privilege": {
        "property": "Authorization",
        "attack": ["T1068 Exploitation for Privilege Escalation", "T1548 Abuse Elevation Control Mechanism"],
        "controls": [
            "Enforce role-based or attribute-based access control server-side.",
            "Drop privileges; run components with least privilege.",
            "Separate control and data planes; deny by default.",
        ],
    },
}

ELEMENT_STRIDE = {
    "external_entity": ["Spoofing", "Repudiation"],
    "process": ["Spoofing", "Tampering", "Repudiation",
                "Information Disclosure", "Denial of Service", "Elevation of Privilege"],
    "data_store": ["Tampering", "Repudiation", "Information Disclosure", "Denial of Service"],
    "data_flow": ["Tampering", "Information Disclosure", "Denial of Service"],
}

LLM_THREATS = [
    {"id": "LLM01", "name": "Prompt Injection",
     "atlas": ["AML.T0051 LLM Prompt Injection", "AML.T0054 LLM Jailbreak"],
     "stride": "Tampering",
     "controls": [
         "Separate system instructions from untrusted content; never concatenate blindly.",
         "Constrain tool/function calling with allow-lists and human approval for high-risk actions.",
         "Filter and label retrieved/third-party content before it reaches the model.",
     ]},
    {"id": "LLM02", "name": "Sensitive Information Disclosure",
     "atlas": ["AML.T0057 LLM Data Leakage"],
     "stride": "Information Disclosure",
     "controls": [
         "Scrub PII/secrets from prompts, context, and training data.",
         "Apply output filtering and least-privilege retrieval scoping.",
     ]},
    {"id": "LLM04", "name": "Data and Model Poisoning",
     "atlas": ["AML.T0020 Poison Training Data", "AML.T0018 Backdoor ML Model"],
     "stride": "Tampering",
     "controls": [
         "Verify provenance and integrity of training/fine-tuning data.",
         "Use data validation, anomaly detection, and signed model artifacts.",
     ]},
    {"id": "LLM05", "name": "Improper Output Handling",
     "atlas": ["AML.T0051 LLM Prompt Injection"],
     "stride": "Elevation of Privilege",
     "controls": [
         "Treat model output as untrusted; encode/validate before downstream use.",
         "Never pass raw output to shells, SQL, or browsers without sanitization.",
     ]},
    {"id": "LLM06", "name": "Excessive Agency",
     "atlas": ["AML.T0053 LLM Plugin Compromise"],
     "stride": "Elevation of Privilege",
     "controls": [
         "Minimize tool permissions and scopes available to the agent.",
         "Require human-in-the-loop for irreversible or sensitive actions.",
     ]},
    {"id": "LLM10", "name": "Unbounded Consumption",
     "atlas": ["AML.T0034 Cost Harvesting", "AML.T0029 Denial of ML Service"],
     "stride": "Denial of Service",
     "controls": [
         "Rate-limit and quota inference requests per identity.",
         "Cap context length, output tokens, and tool-call depth.",
     ]},
]
