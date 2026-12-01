
# Response_Orchastrator_Beta.py
from Exportable_Response_agent.Response_Orchastrator_calling_fuctions.Issue_Storage import (
    save_current_issues,
    load_current_issues
)

from datetime import datetime
import time
import threading
import uvicorn

from pathlib import Path

# Response logic
from Exportable_Response_agent.Response_logic_functions import initialize_kubernetes

# FastAPI application
from Exportable_Response_agent.Response_Orchastrator_calling_fuctions.reaction_api import (
    app
)

# Retrieve pending API requests
from Exportable_Response_agent.Response_Orchastrator_calling_fuctions.Get_Pending_Requests import (
    get_pending_requests
)

# Process incoming issues
from Exportable_Response_agent.Response_Orchastrator_calling_fuctions.Process_New_Issues import (
    process_new_issues,
    RuleSelector
)

from Exportable_Response_agent.Response_Orchastrator_calling_fuctions.Process_Manual_Requests import process_manual_requests

from Exportable_Response_agent.Response_Function_Loader.Function_Loader import load_functions

from Exportable_Response_agent.Execute_Validate_Escalate_Deescalate_Functions.Execute_Validate_Escalate_Deescalate import execute_validate_escalate_descalate

from Exportable_Response_agent.Logging_Config import response_logger

def start_api():
    api_thread = threading.Thread(
        target=uvicorn.run,
        kwargs={
            "app": app,
            "host": "0.0.0.0",
            "port": 8000
        },
        daemon=True
    )

    api_thread.start()


def main():
    

    
    # Initialize Kubernetes
    api_client, apis = initialize_kubernetes()

    # Load response functions (currently disabled)
    
    Actions = load_functions("Actions","Actions_List.json")

    Validations = load_functions("Validations","Validations_List.json")

    Escalations = load_functions("Escalations","Escalations_List.json")

    Deescalation_Checks = load_functions("Deescalation_Check","Deescalation_Checks.json")

    Deescalation_Actions = load_functions("Deescalation_Actions","Deescalation_Actions.json")


    # Initialize rule selector


    base_path = Path(__file__).resolve().parent

    Rule_selector = RuleSelector(
        base_path / "Rules"
    )


        # Restore previously saved issues
    issues, error = load_current_issues()

    if error is not None:
        response_logger.error(
            "Unable to restore saved issues: %s", error
        )
        raise RuntimeError(error)

    # Restore active rules associated with saved issues
    Active_rules = {}

    for ID, issue in issues.items():

        rule_id = issue["Rule_ID"]

        rule = next(
            (
                rule for rule in Rule_selector.rules
                if rule["rule_id"] == rule_id
            ),
            None
        )

        if rule is None:
            issue["Error_Paused"] = True
            issue["Last_Error"] = "Saved rule could not be found"

            response_logger.error(
                "Could not restore rule %s for issue %s",
                rule_id,
                ID
            )

            continue

        Active_rules[rule_id] = rule

    # Start FastAPI
    start_api()

    #print("Up2 Orchestrator running...")

    while True:

        current_time = datetime.now()

        # 1. Collect API requests
        incoming_issues, manual_requests = get_pending_requests()

        # 2. Update issue dictionary
        issues, Active_rules = process_new_issues(
            incoming_issues,
            issues,
            Active_rules,
            Rule_selector,
            current_time
        )
    
        # 3. Process manual requests
        issues = process_manual_requests(manual_requests, issues, current_time)

        # 4. Execute and validate active responses
        for ID, issue in list(issues.items()):
            if issue.get("Error_Paused", False):
                continue
            result, error, updated_issue = execute_validate_escalate_descalate(
                issue,
                Actions,
                Validations,
                Escalations,
                Deescalation_Actions,
                Deescalation_Checks,
                Active_rules,
                current_time,
                apis
            )

            if error is not None:
                updated_issue["Error_Paused"] = True
                updated_issue["Last_Error"] = str(error)
                updated_issue["Last_Error_Time"] = current_time

                response_logger.error("Issue %s failed: %s", ID, error)


            issues[ID] = updated_issue

            if updated_issue.get("Retired") is True:
                del issues[ID]



        # Save current issue state
        success, error = save_current_issues(issues)

        if error is not None:
            raise RuntimeError(error)

        time.sleep(1)


if __name__ == "__main__":
    main()
