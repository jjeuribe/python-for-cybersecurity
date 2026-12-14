# --- detection constants ---
EVENT_ID_LOGON_SUCCESS = 4624
EVENT_ID_LOGON_FAILURE = 4625
LOGON_TYPE_REMOTE_INTERACTIVE= 10
FAILED_LOGON_THRESHOLD = 5

# --- event data ---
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

# --- detection rules ---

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

# --- UI Theme ---

# terminal colors
COLOR_RESET =   "\033[0m"
COLOR_BOLD =    "\033[1m"
COLOR_RED =     "\033[91m"  # Bright red
COLOR_GREEN =   "\033[92m"  # Bright green
COLOR_YELLOW =  "\033[93m"  # Bright yellow
COLOR_BLUE =    "\033[94m"  # Bright blue
COLOR_CYAN =    "\033[96m"  # Bright cyan
COLOR_BLACK =   "\033[90m"  # Bright black

# horizontal separators
TOTAL_WIDTH = 70
DIVIDER_FAT = "=" * TOTAL_WIDTH
DIVIDER_SKINNY = "-" * TOTAL_WIDTH

# text indentation
INDENT = "    "

# --- alert notifications ---

if is_brute_force_attack:
    # critical notification
    severity_badge = "[CRITICAL]"
    severity_color = COLOR_RED
    alert_banner = "SECURITY ALERT 🚨"
    alert_summary = "Potential Brute-Force Attack Detected"
    incident_details = (
        f"{INDENT}{COLOR_BLACK}Account:{COLOR_RESET}            {account_name}\n"
        f"{INDENT}{COLOR_BLACK}Source IP:{COLOR_RESET}          {source_ip_address}\n"
        f"{INDENT}{COLOR_BLACK}Source Port:{COLOR_RESET}        {source_port}\n"
        f"{INDENT}{COLOR_BLACK}Failed Attempts:{COLOR_RESET}    {failed_logons}\n"
        f"{INDENT}{COLOR_BLACK}Logon Type:{COLOR_RESET}         {logon_type}\n"
        f"{INDENT}{COLOR_BLACK}Failure Reason:{COLOR_RESET}     {failure_reason}\n"
        f"{INDENT}{COLOR_BLACK}Timestamp:{COLOR_RESET}          {timestamp}"
    )
    recommended_actions = (
        f"{INDENT}1. Block source IP {source_ip_address} at the perimeter firewall.\n"
        f"{INDENT}2. Check auth logs for '{account_name}' for suspicious activity.\n"
        f"{INDENT}3. Enforce a password reset and verify MFA settings."
    )

elif has_too_many_known_ip_logon_failures:
    # high-priority notification
    severity_badge = "[HIGH]"
    severity_color = COLOR_YELLOW
    alert_banner = "SECURITY WARNING ⚠️"
    alert_summary = "Excessive Failed Remote Logons"
    incident_details =  (
        f"{INDENT}{COLOR_BLACK}Account:{COLOR_RESET}            {account_name}\n"
        f"{INDENT}{COLOR_BLACK}Source IP:{COLOR_RESET}          {source_ip_address}\n"
        f"{INDENT}{COLOR_BLACK}Source Port:{COLOR_RESET}        {source_port}\n"
        f"{INDENT}{COLOR_BLACK}Failed Attempts:{COLOR_RESET}    {failed_logons}\n"
        f"{INDENT}{COLOR_BLACK}Logon Type:{COLOR_RESET}         {logon_type}\n"
        f"{INDENT}{COLOR_BLACK}Failure Reason:{COLOR_RESET}     {failure_reason}\n"
        f"{INDENT}{COLOR_BLACK}Timestamp:{COLOR_RESET}          {timestamp}"
    )
    recommended_actions = (
        f"{INDENT}1. Verify if activity from {source_ip_address} is legitimate.\n"
        f"{INDENT}2. Contact '{account_name}' to confirm login tries.\n"
        f"{INDENT}3. Check for outdated saved credentials.\n"
        f"{INDENT}4. Monitor account for further failed tries."
    )

elif is_logon_failure_from_unknown_source:
    # medium-priority notification
    severity_badge = "[MEDIUM]"
    severity_color = COLOR_BLUE
    alert_banner = "SECURITY NOTICE 📢"
    alert_summary = "Failed Remote Logon from Unknown IP"
    incident_details = (
        f"{INDENT}{COLOR_BLACK}Account:{COLOR_RESET}            {account_name}\n"
        f"{INDENT}{COLOR_BLACK}Source IP:{COLOR_RESET}          {source_ip_address}\n"
        f"{INDENT}{COLOR_BLACK}Source Port:{COLOR_RESET}        {source_port}\n"
        f"{INDENT}{COLOR_BLACK}Logon Type:{COLOR_RESET}         {logon_type}\n"
        f"{INDENT}{COLOR_BLACK}Failure Reason:{COLOR_RESET}     {failure_reason}\n"
        f"{INDENT}{COLOR_BLACK}Timestamp:{COLOR_RESET}          {timestamp}"
    )
    recommended_actions = (
        f"{INDENT}1. Check {source_ip_address} reputation and geolocation.\n"
        f"{INDENT}2. Monitor for repeated login attempts."
    )

else:
    # informational notification
    severity_badge = "[LOW]"
    severity_color = COLOR_GREEN
    alert_banner = "SECURITY INFORMATION ✅"
    alert_summary = "No Suspicious Login Activity Detected"
    incident_details = (
        f"{INDENT}{COLOR_BLACK}Account:{COLOR_RESET}            {account_name}\n"
        f"{INDENT}{COLOR_BLACK}Source IP:{COLOR_RESET}          {source_ip_address}\n"
        f"{INDENT}{COLOR_BLACK}Logon Type:{COLOR_RESET}         {logon_type}\n"
        f"{INDENT}{COLOR_BLACK}Timestamp:{COLOR_RESET}          {timestamp}"
    )
    recommended_actions = f"{INDENT}No immediate action required. Continue monitoring."

# --- header formatting ---
HEADER_TITLE = "SENTINEL SECURITY"
padding_width = TOTAL_WIDTH - len(severity_badge)
dashboard_header = f"{HEADER_TITLE:<{padding_width}}{severity_badge}"

# --- terminal UI ---
print()
print(DIVIDER_FAT)

# --- header ---
print(f"{COLOR_BOLD}{severity_color}{dashboard_header}{COLOR_RESET}")

print(DIVIDER_SKINNY)

# --- security notification ---
print()
print(f"{severity_color}{alert_banner}{COLOR_RESET}")
print()
print(f"{INDENT}{alert_summary}")

print(DIVIDER_SKINNY)

# --- incident details ---
print()
print(f"{COLOR_CYAN}INCIDENT DETAILS 📋{COLOR_RESET}")
print()
print(incident_details)

print(DIVIDER_SKINNY)

# --- recommended actions ---
print()
print(f"{COLOR_BOLD}RECOMMENDED ACTIONS 🛠️{COLOR_RESET}")
print()
print(f"{recommended_actions}")

print()
print(DIVIDER_FAT)

print()
