# --- Detection constants ---
EVENT_ID_PROCESS_CREATION = 4688
PARENT_PROCESS_WORD = "winword.exe"
CHILD_PROCESS_POWERSHELL = "powershell.exe"

# --- Event data ---
event_id = 4688
computer_name = "WKSTN-042"
user_name = "jdoe"
parent_process_name = "winword.exe"
process_name = "powershell.exe"
process_path = "C:\\Users\\Public\\powershell.exe"
is_temp_directory = True
integrity_level = "High"
timestamp = "2026-06-12T09:15:43Z"

# --- Detection Rules ---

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

# --- Display Results ---
print(f"Is Office Spawned Shell: {is_office_spawned_shell}")
print(f"Is Unusual Directory Execution: {is_unusual_directory_execution}")
print(f"Is High-Risk Security Alert: {is_high_risk_process_activity}")
