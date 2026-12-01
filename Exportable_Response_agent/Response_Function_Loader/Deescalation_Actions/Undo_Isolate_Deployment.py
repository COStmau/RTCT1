import time

from ..Kubernetes_API_calls.Kube_API_calls import (
    list_network_policies,
    read_network_policy,
    patch_network_policy,
    list_namespace_pods,
    read_namespaced_pod,
    patch_namespace_pod,
    delete_network_policy,
    read_namespaced_deployment,
    patch_namespaced_deployment
)

from ..Kubernetes_API_calls.Error_Handling import (
    get_api_error_status
)


def undo_isolate_deployment(issue, step_result, Time, parameters, API):

    namespace = step_result["namespace"]
    deployment_name = step_result["deployment"]
    deployment_uid = step_result["deployment_uid"]
    exclusion_label = step_result["exclusion_label"]
    policy_name = step_result["isolation_policy"]

    max_retries = 5
    retry_delay = 0.25

    result = {
        "deployment": deployment_name,
        "namespace": namespace,
        "restored_policies": [],
        "pods_unlabeled": [],
        "deployment_template_restored": False,
        "isolation_policy_deleted": False,
        "status": "Pending"
    }

    try:

        # --------------------------------------------------
        # 1. Restore modified NetworkPolicies
        # --------------------------------------------------

        modified_policies = step_result["modified_policies"]

        for modified_policy_name in modified_policies:

            for attempt in range(max_retries):

                # Retrieve latest version of the policy
                policy, error = read_network_policy(
                    vi=API["networking"],
                    name=modified_policy_name,
                    namespace=namespace
                )

                if error:

                    # Policy no longer exists
                    if get_api_error_status(error) == 404:
                        break

                    result["status"] = "Partial Failure"
                    return result, error

                selector = policy.spec.pod_selector

                if selector is None:
                    break

                original_expressions = (
                    selector.match_expressions or []
                )

                # Remove only the expression added by this issue
                expressions = [
                    {
                        "key": expr.key,
                        "operator": expr.operator,
                        "values": expr.values or []
                    }
                    for expr in original_expressions
                    if not (
                        expr.key == exclusion_label
                        and expr.operator == "DoesNotExist"
                    )
                ]

                # Policy has already been restored
                if len(expressions) == len(original_expressions):
                    break

                body = {
                    "metadata": {
                        "resourceVersion":
                            policy.metadata.resource_version
                    },
                    "spec": {
                        "podSelector": {
                            "matchLabels":
                                selector.match_labels or {},
                            "matchExpressions": expressions
                        }
                    }
                }

                _, error = patch_network_policy(
                    vi=API["networking"],
                    name=modified_policy_name,
                    namespace=namespace,
                    body=body
                )

                if error:

                    status = get_api_error_status(error)

                    # Retry resource version conflicts
                    if status == 409 and attempt < max_retries - 1:
                        time.sleep(retry_delay)
                        continue

                    # Policy was deleted during operation
                    if status == 404:
                        break

                    result["status"] = "Partial Failure"
                    return result, error

                result["restored_policies"].append(
                    modified_policy_name
                )

                break

        # --------------------------------------------------
        # 2. Restore the Deployment's Pod template
        # --------------------------------------------------

        for attempt in range(max_retries):

            # Retrieve latest version of Deployment
            deployment, error = read_namespaced_deployment(
                vi=API["apps"],
                name=deployment_name,
                namespace=namespace
            )

            if error:

                # Deployment may have been deleted at Tier 3
                if get_api_error_status(error) == 404:
                    break

                result["status"] = "Partial Failure"
                return result, error

            # Do not modify a replacement Deployment
            if deployment.metadata.uid != deployment_uid:
                break

            template_labels = (
                deployment.spec.template.metadata.labels or {}
            )

            # Deployment template has already been restored
            if exclusion_label not in template_labels:

                result["deployment_template_restored"] = True
                break

            _, error = patch_namespaced_deployment(
                vi=API["apps"],
                name=deployment_name,
                namespace=namespace,
                body={
                    "metadata": {
                        "resourceVersion":
                            deployment.metadata.resource_version
                    },
                    "spec": {
                        "template": {
                            "metadata": {
                                "labels": {
                                    exclusion_label: None
                                }
                            }
                        }
                    }
                }
            )

            if error:

                status = get_api_error_status(error)

                # Retry resource version conflicts
                if status == 409 and attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    continue

                # Deployment was deleted during operation
                if status == 404:
                    break

                result["status"] = "Partial Failure"
                return result, error

            result["deployment_template_restored"] = True

            break

        # --------------------------------------------------
        # 3. Remove exclusion labels from existing Pods
        # --------------------------------------------------

        pods, error = list_namespace_pods(
            API["core"], namespace
        )

        if error:
            result["status"] = "Partial Failure"
            return result, error

        for pod in pods.items:

            labels = pod.metadata.labels or {}

            if exclusion_label not in labels:
                continue

            pod_name = pod.metadata.name
            pod_uid = pod.metadata.uid

            for attempt in range(max_retries):

                # Retrieve latest version of the Pod
                current_pod, error = read_namespaced_pod(
                    vi=API["core"],
                    name=pod_name,
                    namespace=namespace
                )

                if error:

                    # Pod no longer exists
                    if get_api_error_status(error) == 404:
                        break

                    result["status"] = "Partial Failure"
                    return result, error

                # Do not modify a replacement Pod
                if current_pod.metadata.uid != pod_uid:
                    break

                current_labels = (
                    current_pod.metadata.labels or {}
                )

                # Pod has already been restored
                if exclusion_label not in current_labels:
                    break

                _, error = patch_namespace_pod(
                    vi=API["core"],
                    name=pod_name,
                    namespace=namespace,
                    body={
                        "metadata": {
                            "resourceVersion":
                                current_pod.metadata.resource_version,
                            "labels": {
                                exclusion_label: None
                            }
                        }
                    }
                )

                if error:

                    status = get_api_error_status(error)

                    # Retry resource version conflicts
                    if status == 409 and attempt < max_retries - 1:
                        time.sleep(retry_delay)
                        continue

                    # Pod was deleted during operation
                    if status == 404:
                        break

                    result["status"] = "Partial Failure"
                    return result, error

                result["pods_unlabeled"].append({
                    "name": pod_name,
                    "uid": pod_uid
                })

                break

        # --------------------------------------------------
        # 4. Delete the isolation NetworkPolicy
        # --------------------------------------------------

        if step_result["isolation_policy_created"]:

            _, error = delete_network_policy(
                vi=API["networking"],
                name=policy_name,
                namespace=namespace
            )

            if error:

                # Ignore an already deleted policy
                if get_api_error_status(error) != 404:

                    result["status"] = "Partial Failure"
                    return result, error

            result["isolation_policy_deleted"] = True

        # --------------------------------------------------
        # 5. Complete de-escalation
        # --------------------------------------------------

        result["status"] = "Completed"

        return result, None

    except Exception as error:

        result["status"] = "Partial Failure"

        return result, str(error)