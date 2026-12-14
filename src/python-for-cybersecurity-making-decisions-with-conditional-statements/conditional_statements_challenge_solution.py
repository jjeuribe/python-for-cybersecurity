# --- detection constants --- 
EVENT_ID_PROCESS_CREATION = 4688
PARENT_PROCESS_WORD = "winword.exe"
CHILD_PROCESS_POWERSHELL = "powershell.exe"

# --- event data --- 
event_id = 4688
computer_name = "WKSTN-042"
user_name = "jdoe"
parent_process_name = "winword.exe"
process_name = "powershell.exe"
process_path = "C:\\Users\\Public\\powershell.exe"
is_temp_directory = True
integrity_level = "High"
timestamp = "2026-06-12T09:15:43Z"

# --- detection rules ---

# Is this a process creation event? (Event ID 4688)
is_process_creation = event_id == EVENT_ID_PROCESS_CREATION 

# Is the parent process Microsoft Word?
is_parent_word_process = parent_process_name == PARENT_PROCESS_WORD 

# Is the child process PowerShell? 
is_child_powershell_process = process_name == CHILD_PROCESS_POWERSHELL

# Detect script interpreters spawned by Office applications
is_office_spawned_shell = (
    is_process_creation and 
    is_parent_word_process and 
    is_child_powershell_process
)

# Detect process execution from an unusual directory
is_unusual_directory_execution = is_temp_directory

# Detect high-risk process execution 
# (Office-spawned shell + unusual directory) 
is_high_risk_process_activity = (
    is_office_spawned_shell and 
    is_unusual_directory_execution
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
TOTAL_WIDTH = 60
DIVIDER_FAT = "=" * TOTAL_WIDTH
DIVIDER_SKINNY = "-" * TOTAL_WIDTH

# text indentation
INDENT = "  "

# --- alert notifications ---

if is_high_risk_process_activity:
    # critical notification
    alert_severity = "high"
    alert_severity_color = COLOR_RED
    alert_severity_icon = "🔴"
    alert_status = "High-priority investigation required"
    alert_headline = "High-Risk Process Activity Detected"
    alert_summary = (
        f"{INDENT}Microsoft Word spawned PowerShell, which executed\n"
        f"{INDENT}from an unusual directory. This behavior could\n"
        f"{INDENT}indicate malicious document activity."
    )
    recommended_actions = (
        f"{INDENT}1. Investigate the Word document and its macros.\n"
        f"{INDENT}2. Review PowerShell activity and execution logs.\n"
        f"{INDENT}3. Verify the executable's legitimacy.\n"
        f"{INDENT}4. Isolate the computer if malicious activity is confirmed."
    )

elif is_office_spawned_shell or is_unusual_directory_execution:
    # medium-priority notification
    alert_severity = "medium"
    alert_severity_color = COLOR_YELLOW
    alert_severity_icon = "🟡"
    alert_status = "Awaiting investigation"
    alert_headline = "Suspicious Process Execution Detected"

    if is_office_spawned_shell:
        alert_summary = (
            f"{INDENT}Microsoft Word spawned PowerShell. This behavior\n"
            f"{INDENT}could indicate a suspicious document or macro."
        )
        recommended_actions = (
            f"{INDENT}1. Investigate the Word document.\n"
            f"{INDENT}2. Review PowerShell activity and execution logs.\n"
            f"{INDENT}3. Check for unusual commands or scripts."
        )
    else:
        alert_summary = (
            f"{INDENT}A process executed from an unusual directory.\n"
            f"{INDENT}This behavior could indicate unauthorized tooling."
        )
        recommended_actions = (
            f"{INDENT}1. Verify the executable's legitimacy and file hash.\n"
            f"{INDENT}2. Investigate how the file arrived in the directory.\n"
            f"{INDENT}3. Review parent process logs for unusual activity."
        )

else:
    # informational notification
    alert_severity = "low"
    alert_severity_color = COLOR_GREEN
    alert_severity_icon = "🟢"
    alert_status = "No action required"
    alert_headline = "No Suspicious Activity Detected"
    alert_summary = (
        f"{INDENT}No suspicious process execution patterns were\n"
        f"{INDENT}identified in the monitored event."
    )
    recommended_actions = (
        f"{INDENT}1. No immediate action required.\n"
        f"{INDENT}2. Continue monitoring system activity."
    )

incident_details = (
    f"{INDENT}{COLOR_BLACK}Host:{COLOR_RESET}               {computer_name}\n"
    f"{INDENT}{COLOR_BLACK}User:{COLOR_RESET}               {user_name}\n"
    f"{INDENT}{COLOR_BLACK}Event ID:{COLOR_RESET}           {event_id}\n"
    f"{INDENT}{COLOR_BLACK}Timestamp:{COLOR_RESET}          {timestamp}\n\n"
    f"{INDENT}{COLOR_BLACK}Parent Process:{COLOR_RESET}     {parent_process_name}\n"
    f"{INDENT}{COLOR_BLACK}Child Process:{COLOR_RESET}      {process_name}\n"
    f"{INDENT}{COLOR_BLACK}Process Path:{COLOR_RESET}       {process_path}\n"
    f"{INDENT}{COLOR_BLACK}Integrity Level:{COLOR_RESET}    {integrity_level}"
)

# --- header formatting ---
DASHBOARD_HEADER = "🛡️  SECURITY ALERT SYSTEM"
DASHBOARD_FOOTER = f"STATUS: {alert_status}"
header_right_edge = (TOTAL_WIDTH + len(DASHBOARD_HEADER)) // 2
footer_right_edge = (TOTAL_WIDTH + len(DASHBOARD_FOOTER)) // 2

# --- terminal UI --- 
print()

# --- dashboard header ---
print(DIVIDER_FAT)
print(f"{COLOR_BOLD}{COLOR_BLUE}{DASHBOARD_HEADER:>{header_right_edge}}{COLOR_RESET}")
print(DIVIDER_FAT)
print()

# --- alert level ---
print(f"{INDENT}{alert_severity_icon} ALERT LEVEL: {COLOR_BOLD}{alert_severity_color}{alert_severity.upper()}{COLOR_RESET}")
print()
print(f"{INDENT}{alert_headline}")
print()
print(f"{alert_summary}")
print()

# --- incident details ---
print(DIVIDER_SKINNY)
print(f"{INDENT}📋 {COLOR_CYAN}INCIDENT DETAILS{COLOR_RESET}")
print(DIVIDER_SKINNY)
print()

print(f"{incident_details}")
print()

# --- detection results ---
print(DIVIDER_SKINNY)
print(f"{INDENT}🔍 {COLOR_CYAN}DETECTION RESULTS{COLOR_RESET}")
print(DIVIDER_SKINNY)
print()

print(
    f"{INDENT}{'🚨' if is_office_spawned_shell else '✅'} "
    f"{'Office spawned PowerShell':<32}"
    f"{f'{COLOR_RED}DETECTED' if is_office_spawned_shell else f'{COLOR_GREEN}NOT DETECTED'}{COLOR_RESET}"
)

print(
    f"{INDENT}{'🚨' if is_unusual_directory_execution else '✅'} "
    f"{'Unusual directory execution':<32}"
    f"{f'{COLOR_RED}DETECTED' if is_unusual_directory_execution else f'{COLOR_GREEN}NOT DETECTED'}{COLOR_RESET}"
)

print(
    f"{INDENT}{'🚨' if is_high_risk_process_activity else '✅'} "
    f"{'High-risk process activity':<32}"
    f"{f'{COLOR_RED}DETECTED' if is_high_risk_process_activity else f'{COLOR_GREEN}NOT DETECTED'}{COLOR_RESET}"
)
print()

# --- recommended actions ---
print(DIVIDER_SKINNY)
print(f"{INDENT}🛡️  {COLOR_CYAN}RECOMMENDED ACTIONS{COLOR_RESET}")
print(DIVIDER_SKINNY)
print()

print(f"{recommended_actions}")
print()

# --- dashboard footer ---
print(DIVIDER_FAT)
print(f"{alert_severity_color}{DASHBOARD_FOOTER:>{footer_right_edge}}{COLOR_RESET}")
print(DIVIDER_FAT)

print()
