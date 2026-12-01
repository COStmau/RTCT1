from ..Kubernetes_API_calls.Kube_API_calls import (
    read_namespaced_deployment_scale
)


def validate_deployment_scaled_down(issue, Time, parameters, API):
    """
    Validates whether the Deployment has reached its target
    replica count.

    Returns:
        (True, None)  - Deployment successfully scaled down
        (False, None) - Deployment has not reached target
        (None, error) - API or configuration error
    """

    try:
        # Retrieve current tier's execution result
        current_step = str(issue["Current_Step"])
        execution_result = issue["Execution_Result"][current_step]

        namespace = execution_result["namespace"]
        deployment_name = execution_result["deployment"]
        deployment_uid = execution_result["deployment_uid"]
        target_replicas = execution_result["target_replicas"]

        # Retrieve current Deployment scale
        scale, error = read_namespaced_deployment_scale(
            vi=API["apps"],
            name=deployment_name,
            namespace=namespace
        )

        if error:
            return None, error

        # Verify that this is the original Deployment
        if scale.metadata.uid != deployment_uid:
            return None, "Deployment UID has changed"

        # Retrieve desired replica count
        desired_replicas = scale.spec.replicas

        # Kubernetes may omit a zero desired replica count
        if desired_replicas is None:
            desired_replicas = 0

        # Retrieve actual replica count
        actual_replicas = (
            scale.status.replicas
            if scale.status is not None else None
        )

        # Debugging output
        print(
            f"Scale validation | "
            f"Desired: {desired_replicas} | "
            f"Actual: {actual_replicas} | "
            f"Target: {target_replicas}"
        )

        # Verify desired replica count
        if desired_replicas != target_replicas:
            return False, None

        # Verify actual replica count
        if actual_replicas != target_replicas:
            return False, None

        return True, None

    except Exception as e:
        return None, str(e)