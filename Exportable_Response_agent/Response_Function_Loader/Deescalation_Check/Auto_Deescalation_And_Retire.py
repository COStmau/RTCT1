def auto_deescalation_and_retire(issue, Time, parameters, API):
    """
    Automatically deescalates all tiers and retires an issue
    after successful execution and validation.

    Returns:
        ((True, rollback_steps, True), None)
            if automatic deescalation is needed.

        ((False, None, None), None)
            if execution or validation is incomplete.

        (None, error)
            if an error occurs.
    """

    try:

        # Check execution status
        if issue.get("Execution_Status") != "Completed":
            return (False, None, None), None

        # Check validation status
        if issue.get("Validation_Status") != "Completed":
            return (False, None, None), None

        # Roll back all tiers and retire
        rollback_steps = issue["Current_Step"]
        retire_issue = True

        return (True, rollback_steps, retire_issue), None

    except Exception as e:
        return None, str(e)