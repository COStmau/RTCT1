from kubernetes.client.exceptions import ApiException


def validate_deployment_isolation(issue, Time, parameters, API):
    """
    Verifies that the Deployment isolation NetworkPolicy exists
    and is configured to deny all ingress and egress traffic.

    Returns:
        (True, None)  - Isolation policy correctly configured
        (False, None) - Isolation policy missing or incorrect
        (None, error) - API or configuration error
    """

    try:
        # Retrieve current tier's execution result
        current_step = str(issue["Current_Step"])
        execution_result = issue["Execution_Result"][current_step]

        namespace = execution_result["namespace"]
        policy_name = execution_result["isolation_policy"]
        exclusion_label = execution_result["exclusion_label"]

        # Retrieve isolation NetworkPolicy
        try:
            policy = API["networking"].read_namespaced_network_policy(
                name=policy_name,
                namespace=namespace
            )

        except ApiException as e:
            if e.status == 404:
                return False, None

            return None, str(e)

        # Verify the policy selects the isolation label
        match_labels = policy.spec.pod_selector.match_labels or {}

        if match_labels != {exclusion_label: "true"}:
            return False, None

        if policy.spec.pod_selector.match_expressions:
            return False, None

        # Verify both ingress and egress are restricted
        policy_types = policy.spec.policy_types or []

        if "Ingress" not in policy_types:
            return False, None

        if "Egress" not in policy_types:
            return False, None

        # Verify no ingress or egress traffic is permitted
        if policy.spec.ingress or policy.spec.egress:
            return False, None

        return True, None

    except Exception as e:
        return None, str(e)