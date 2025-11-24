# OWASP Top 10 2025 Complete CWE Mapping
# Source: https://owasp.org/Top10/2025/

OWASP_2025_CATEGORIES = {
    "A01": {
        "name": "Broken Access Control",
        "rank": 1,
        "incidence_rate": 3.73,
        "cwe_count": 40,
        "description": "Access control enforces policy such that users cannot act outside of their intended permissions.",
        "key_changes_from_2021": "SSRF (Server-Side Request Forgery) merged into this category",
        "cwes": [
            "CWE-22", "CWE-23", "CWE-35", "CWE-59", "CWE-200", "CWE-201", "CWE-219", 
            "CWE-264", "CWE-275", "CWE-284", "CWE-285", "CWE-352", "CWE-359", "CWE-377",
            "CWE-402", "CWE-425", "CWE-441", "CWE-497", "CWE-538", "CWE-540", "CWE-548",
            "CWE-552", "CWE-566", "CWE-601", "CWE-639", "CWE-651", "CWE-668", "CWE-706",
            "CWE-862", "CWE-863", "CWE-913", "CWE-922", "CWE-918", "CWE-939", "CWE-942",
            "CWE-1021", "CWE-1220", "CWE-1230", "CWE-1283", "CWE-1335"
        ],
        "critical_cwes": {
            "CWE-22": "Path Traversal",
            "CWE-284": "Improper Access Control",
            "CWE-862": "Missing Authorization",
            "CWE-863": "Incorrect Authorization",
            "CWE-918": "Server-Side Request Forgery (SSRF)"
        }
    },
    "A02": {
        "name": "Security Misconfiguration",
        "rank": 2,
        "incidence_rate": 3.00,
        "cwe_count": 16,
        "description": "Security misconfiguration occurs when security settings are defined, implemented, or maintained incorrectly.",
        "key_changes_from_2021": "Moved up from #5 to #2 due to increased complexity in cloud and IaC",
        "cwes": [
            "CWE-2", "CWE-11", "CWE-13", "CWE-15", "CWE-16", "CWE-260", "CWE-315",
            "CWE-520", "CWE-526", "CWE-537", "CWE-541", "CWE-611", "CWE-614",
            "CWE-756", "CWE-776", "CWE-942"
        ],
        "critical_cwes": {
            "CWE-16": "Configuration",
            "CWE-2": "Environment Configuration",
            "CWE-611": "Improper Restriction of XML External Entity Reference",
            "CWE-614": "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute"
        }
    },
    "A03": {
        "name": "Software Supply Chain Failures",
        "rank": 3,
        "incidence_rate": 5.19,
        "cwe_count": 5,
        "description": "Compromises occurring within or across the entire ecosystem of software dependencies, build systems, and distribution infrastructure.",
        "key_changes_from_2021": "NEW CATEGORY - Expanded from 'Vulnerable and Outdated Components'",
        "cwes": [
            "CWE-345", "CWE-346", "CWE-426", "CWE-494", "CWE-829"
        ],
        "critical_cwes": {
            "CWE-345": "Insufficient Verification of Data Authenticity",
            "CWE-494": "Download of Code Without Integrity Check",
            "CWE-829": "Inclusion of Functionality from Untrusted Control Sphere"
        }
    },
    "A04": {
        "name": "Cryptographic Failures",
        "rank": 4,
        "incidence_rate": 3.80,
        "cwe_count": 32,
        "description": "Failures related to cryptography (or lack thereof) that often lead to exposure of sensitive data.",
        "key_changes_from_2021": "Dropped from #2 to #4",
        "cwes": [
            "CWE-261", "CWE-296", "CWE-310", "CWE-319", "CWE-321", "CWE-322", "CWE-323",
            "CWE-324", "CWE-325", "CWE-326", "CWE-327", "CWE-328", "CWE-329", "CWE-330",
            "CWE-331", "CWE-334", "CWE-335", "CWE-336", "CWE-337", "CWE-338", "CWE-340",
            "CWE-347", "CWE-523", "CWE-720", "CWE-757", "CWE-759", "CWE-760", "CWE-780",
            "CWE-818", "CWE-916", "CWE-942", "CWE-1204"
        ],
        "critical_cwes": {
            "CWE-259": "Use of Hard-coded Password",
            "CWE-326": "Inadequate Encryption Strength",
            "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
            "CWE-798": "Use of Hard-coded Credentials"
        }
    },
    "A05": {
        "name": "Injection",
        "rank": 5,
        "incidence_rate": None,  # Highest CVE count
        "cwe_count": 38,
        "description": "User-controlled input is interpreted as commands or queries, leading to arbitrary code execution.",
        "key_changes_from_2021": "Dropped from #3 to #5",
        "cwes": [
            "CWE-20", "CWE-74", "CWE-75", "CWE-77", "CWE-78", "CWE-79", "CWE-80",
            "CWE-83", "CWE-87", "CWE-88", "CWE-89", "CWE-90", "CWE-91", "CWE-93",
            "CWE-94", "CWE-95", "CWE-96", "CWE-97", "CWE-98", "CWE-99", "CWE-100",
            "CWE-113", "CWE-116", "CWE-138", "CWE-184", "CWE-470", "CWE-471",
            "CWE-564", "CWE-610", "CWE-643", "CWE-644", "CWE-652", "CWE-917",
            "CWE-1236", "CWE-1287", "CWE-1321", "CWE-1333", "CWE-1336"
        ],
        "critical_cwes": {
            "CWE-79": "Cross-site Scripting (XSS)",
            "CWE-89": "SQL Injection",
            "CWE-78": "OS Command Injection",
            "CWE-94": "Code Injection",
            "CWE-917": "Expression Language Injection"
        }
    },
    "A06": {
        "name": "Insecure Design",
        "rank": 6,
        "incidence_rate": None,
        "cwe_count": 25,
        "description": "Missing or ineffective control design, representing weaknesses in architecture and design.",
        "key_changes_from_2021": "Dropped from #4 to #6",
        "cwes": [
            "CWE-73", "CWE-183", "CWE-209", "CWE-213", "CWE-235", "CWE-256", "CWE-257",
            "CWE-266", "CWE-269", "CWE-280", "CWE-306", "CWE-307", "CWE-320", "CWE-350",
            "CWE-522", "CWE-539", "CWE-579", "CWE-598", "CWE-602", "CWE-650", "CWE-653",
            "CWE-656", "CWE-657", "CWE-799", "CWE-841"
        ],
        "critical_cwes": {
            "CWE-209": "Generation of Error Message Containing Sensitive Information",
            "CWE-256": "Unprotected Storage of Credentials",
            "CWE-522": "Insufficiently Protected Credentials",
            "CWE-798": "Use of Hard-coded Credentials"
        }
    },
    "A07": {
        "name": "Authentication Failures",
        "rank": 7,
        "incidence_rate": None,
        "cwe_count": 36,
        "description": "Confirmation of user identity, authentication, and session management failures.",
        "key_changes_from_2021": "Name change from 'Identification and Authentication Failures'",
        "cwes": [
            "CWE-255", "CWE-259", "CWE-287", "CWE-288", "CWE-290", "CWE-294", "CWE-295",
            "CWE-297", "CWE-300", "CWE-302", "CWE-303", "CWE-304", "CWE-305", "CWE-306",
            "CWE-307", "CWE-346", "CWE-384", "CWE-521", "CWE-523", "CWE-549", "CWE-550",
            "CWE-551", "CWE-556", "CWE-620", "CWE-640", "CWE-798", "CWE-804", "CWE-836",
            "CWE-940", "CWE-1216", "CWE-1244", "CWE-1246", "CWE-1252", "CWE-1294",
            "CWE-1311", "CWE-1314"
        ],
        "critical_cwes": {
            "CWE-287": "Improper Authentication",
            "CWE-306": "Missing Authentication for Critical Function",
            "CWE-307": "Improper Restriction of Excessive Authentication Attempts",
            "CWE-798": "Use of Hard-coded Credentials",
            "CWE-640": "Weak Password Recovery Mechanism"
        }
    },
    "A08": {
        "name": "Software or Data Integrity Failures",
        "rank": 8,
        "incidence_rate": None,
        "cwe_count": 10,
        "description": "Code and infrastructure that does not protect against integrity violations.",
        "key_changes_from_2021": "No rank change",
        "cwes": [
            "CWE-345", "CWE-353", "CWE-426", "CWE-494", "CWE-502", "CWE-565",
            "CWE-784", "CWE-829", "CWE-830", "CWE-915"
        ],
        "critical_cwes": {
            "CWE-502": "Deserialization of Untrusted Data",
            "CWE-829": "Inclusion of Functionality from Untrusted Control Sphere",
            "CWE-494": "Download of Code Without Integrity Check"
        }
    },
    "A09": {
        "name": "Logging & Alerting Failures",
        "rank": 9,
        "incidence_rate": None,
        "cwe_count": 9,
        "description": "Insufficient logging, monitoring, or alerting to detect and respond to breaches.",
        "key_changes_from_2021": "Name change from 'Security Logging and Monitoring Failures'",
        "cwes": [
            "CWE-117", "CWE-223", "CWE-532", "CWE-778", "CWE-779", "CWE-780",
            "CWE-785", "CWE-829", "CWE-940"
        ],
        "critical_cwes": {
            "CWE-117": "Improper Output Neutralization for Logs",
            "CWE-532": "Insertion of Sensitive Information into Log File",
            "CWE-778": "Insufficient Logging"
        }
    },
    "A10": {
        "name": "Mishandling of Exceptional Conditions",
        "rank": 10,
        "incidence_rate": None,
        "cwe_count": 24,
        "description": "Improper handling of errors and exceptions leading to unpredictable or insecure behavior.",
        "key_changes_from_2021": "NEW CATEGORY",
        "cwes": [
            "CWE-209", "CWE-248", "CWE-252", "CWE-273", "CWE-311", "CWE-389", "CWE-390",
            "CWE-391", "CWE-392", "CWE-396", "CWE-397", "CWE-400", "CWE-404", "CWE-405",
            "CWE-460", "CWE-544", "CWE-599", "CWE-636", "CWE-703", "CWE-754", "CWE-755",
            "CWE-756", "CWE-1088", "CWE-1357"
        ],
        "critical_cwes": {
            "CWE-209": "Generation of Error Message Containing Sensitive Information",
            "CWE-252": "Unchecked Return Value",
            "CWE-636": "Not Failing Securely ('Failing Open')",
            "CWE-755": "Improper Handling of Exceptional Conditions"
        }
    }
}

# Total CWE Count: 248 unique CWEs across 10 categories
# Total CVEs analyzed: ~175,000
# Data sources: 2.8M+ applications from 13+ contributors

def get_category_by_rank(rank):
    """Get category info by rank number (1-10)"""
    for key, value in OWASP_2025_CATEGORIES.items():
        if value["rank"] == rank:
            return {key: value}
    return None

def get_all_cwes():
    """Get flat list of all CWEs across categories"""
    all_cwes = set()
    for category in OWASP_2025_CATEGORIES.values():
        all_cwes.update(category["cwes"])
    return sorted(all_cwes)

def get_critical_cwes():
    """Get all critical CWEs from all categories"""
    critical = {}
    for cat_id, category in OWASP_2025_CATEGORIES.items():
        if "critical_cwes" in category:
            for cwe, desc in category["critical_cwes"].items():
                critical[cwe] = {
                    "description": desc,
                    "category": cat_id,
                    "category_name": category["name"]
                }
    return critical

def get_new_categories():
    """Get categories new in 2025"""
    return {
        "A03": OWASP_2025_CATEGORIES["A03"],
        "A10": OWASP_2025_CATEGORIES["A10"]
    }
