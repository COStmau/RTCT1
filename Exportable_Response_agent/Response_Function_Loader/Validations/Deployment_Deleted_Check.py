from ..Kubernetes_API_calls.Kube_API_calls import list_deployments


def validate_deployment_uid_deleted(issue, Time, parameters, API):
    """
    Validates whether the deployment with the specified UID
    has been deleted.

    Returns:
        (True, None)  - Deployment has been deleted
        (False, None) - Deployment still exists
        (None, error) - API or configuration error
    """

    try:
        # Retrieve current tier's execution result
        current_step = str(issue["Current_Step"])
        execution_result = issue["Execution_Result"][current_step]

        namespace = execution_result["namespace"]
        deployment_uid = execution_result["deployment_uid"]

        if not deployment_uid:
            return None, "Deployment UID is missing"

        # List all deployments in the namespace
        deployments, error = list_deployments(
            API["apps"], namespace
        )

        if error:
            return None, error

        # Check whether the original deployment still exists
        for deployment in deployments.items:
            if deployment.metadata.uid == deployment_uid:
                return False, None

        return True, None

    except Exception as e:
        return None, str(e)