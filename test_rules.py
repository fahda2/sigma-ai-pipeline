"""
Tests every Sigma rule in the rules/ folder against two sets of Windows logs.
For each rule it runs Chainsaw on the attack logs (the rule SHOULD fire) and on
clean benign logs (the rule should NOT fire), then prints a results table.
"""

import json        # to read Chainsaw's JSON output
import os          # to list the rule files in a folder
import subprocess  # to run the Chainsaw program from Python

# Where the Chainsaw program and its field-mapping file live
CHAINSAW = "tools/chainsaw_app/chainsaw"
MAPPING = "tools/chainsaw_app/mappings/sigma-event-logs-all.yml"

# Folders used by this script
RULES_FOLDER = "rules"
ATTACK_LOGS = "data/attack_logs"
BENIGN_LOGS = "data/benign_logs"
OUTPUT_FILE = "results/last_hunt.json"


def run_chainsaw(rule_path, logs_folder):
    """Run one rule over a folder of logs and return the list of detections."""
    # Build the same command we tested by hand in the terminal
    command = [CHAINSAW, "hunt", logs_folder,
               "-s", rule_path,           # the Sigma rule to use
               "--mapping", MAPPING,      # tells Chainsaw how Sigma fields map to Windows events
               "--json", "-q",            # JSON output, no banner text
               "--skip-errors",           # don't stop on one broken log file
               "-o", OUTPUT_FILE]         # write results to this file
    # Run it and wait for it to finish
    subprocess.run(command, check=True)
    # Open the JSON file Chainsaw wrote and turn it into a Python list
    with open(OUTPUT_FILE) as file:
        detections = json.load(file)
    return detections


def count_files(detections):
    """Count how many different log files had at least one detection."""
    file_names = []  # list of unique file paths we've seen
    for detection in detections:
        path = detection["document"]["path"]  # which .evtx file this hit came from
        if path not in file_names:            # only count each file once
            file_names.append(path)
    return len(file_names)


def main():
    """Test every rule and print one line of results per rule."""
    # Get the rule files in name order (1_..., 2_..., ...)
    rule_files = sorted(os.listdir(RULES_FOLDER))
    # Print the table header
    print("RULE".ljust(36), "ATTACK HITS".ljust(13), "ATTACK FILES".ljust(14), "BENIGN HITS")
    for rule_file in rule_files:
        # Skip anything that isn't a Sigma rule
        if not rule_file.endswith(".yml"):
            continue
        rule_path = os.path.join(RULES_FOLDER, rule_file)
        # Run the rule on attack logs, then on benign logs
        attack_hits = run_chainsaw(rule_path, ATTACK_LOGS)
        benign_hits = run_chainsaw(rule_path, BENIGN_LOGS)
        # Print the numbers for this rule on one line
        print(rule_file.ljust(36),
              str(len(attack_hits)).ljust(13),
              str(count_files(attack_hits)).ljust(14),
              len(benign_hits))


# Only run main() when this file is started directly (python test_rules.py)
if __name__ == "__main__":
    main()
