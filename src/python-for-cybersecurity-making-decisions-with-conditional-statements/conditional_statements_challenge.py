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
    # TODO: What happens when a high-risk condition is met?
    # Think about which alert properties should be used, like 
    # severity, color, icon, headline, summary,recommended actions, etc.
    pass

elif is_office_spawned_shell or is_unusual_directory_execution:
    # medium-priority notification
    # TODO: What alert properties should be used here?
    pass

    if is_office_spawned_shell:
        # TODO: You already know you're dealing with a medium-priority
        # alert. How can you determine which suspicious behavior
        # triggered this and provide the appropriate messages and
        # recommended actions?
        pass
    else:
        # TODO: What other scenario could have triggered this notification?
        # Provide a different summary and recommended actions for this case.
        pass
else:
    # informational notification
    # TODO: What should happen when none of the previous conditions are met?
    # Generate an informational notification.
    pass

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

# TODO: Can you make the detection results more informative?
# Use ternary operators to dynamically display the appropriate
# icon and detection status depending on each Boolean expression.
print(f"{INDENT}Office spawned PowerShell")
print(f"{INDENT}Unusual directory execution") 
print(f"{INDENT}High-risk process activity")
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
