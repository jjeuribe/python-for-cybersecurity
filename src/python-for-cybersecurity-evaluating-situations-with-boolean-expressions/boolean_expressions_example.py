# --- Detection constants ---
EVENT_ID_LOGON_SUCCESS = 4624
EVENT_ID_LOGON_FAILURE = 4625
LOGON_TYPE_REMOTE_INTERACTIVE= 10
FAILED_LOGON_THRESHOLD = 5

# --- Event data ---
event_id = 4625
account_name = "jsmith"
logon_type = 10
failed_logons = 7
source_ip_address = "198.51.100.23"
source_port = 49832
failure_reason = "Unknown user name or bad password"
is_account_enabled = True
is_source_ip_known = False
timestamp = "2026-05-09T14:32:18Z"

# --- Detection Rules ---

# Is this a failed logon event?
is_logon_failure = event_id == EVENT_ID_LOGON_FAILURE

# Is this a remote interactive logon?
is_remote_interactive_logon = logon_type == LOGON_TYPE_REMOTE_INTERACTIVE

# Is this a failed remote logon?
is_failed_remote_logon = is_logon_failure and is_remote_interactive_logon

# Have failed logon attempts reached the predefined threshold?
has_reached_failed_logon_threshold = failed_logons >= FAILED_LOGON_THRESHOLD

# Is this a failed remote logon coming from a known source IP address?
is_logon_failure_from_known_source = (
    is_failed_remote_logon and
    is_source_ip_known
)

# Is this a potential brute-force attack?
is_brute_force_attack = (
    is_failed_remote_logon and
    has_reached_failed_logon_threshold and
    not is_source_ip_known
)

# Are there too many failed remote logons coming from a known IP address?
has_too_many_known_ip_logon_failures = (
    is_logon_failure_from_known_source and
    has_reached_failed_logon_threshold
)

# Is this a failed remote logon coming from an unknown source IP address?
is_logon_failure_from_unknown_source = (
    is_failed_remote_logon and
    not is_source_ip_known
)

print(f"Is this a failed remote logon coming from a known source IP address?: {is_logon_failure_from_known_source}")
print(f"Is this a potential brute-force attack? {is_brute_force_attack}")
print(f"Are there too many failed remote logons coming from a known IP address? {has_too_many_known_ip_logon_failures}")
print(f"Is this a failed remote logon coming from an unknown source IP address? {is_logon_failure_from_unknown_source}")
