from ..Kubernetes_API_calls.Kube_API_calls import (
    patch_namespaced_deployment_scale,
    read_namespaced_deployment,
    read_namespaced_deployment_scale
)



from ..Kubernetes_API_calls.Error_Handling import (
    get_api_error_status
)


def undo_scale_down_deployment(issue, step_result, Time, parameters, API):
    """
    Restore a Deployment's original desired replica count.

    Does not recreate deleted Deployments or modify
    Tier-1 isolation restrictions.

    Returns:
        (result, error)
        error is None on success.
    """

    namespace = step_result["namespace"]
    deployment_name = step_result["deployment"]
    deployment_uid = step_result["deployment_uid"]
    original_replicas = step_result["original_replicas"]

    result = {
        "deployment": deployment_name,
        "namespace": namespace,
        "deployment_uid": deployment_uid,
        "original_replicas": original_replicas,
        "previous_replicas": None,
        "observed_replicas": None,
        "restored_replicas": None,
        "scale_updated": False,
        "scale_restored": False,
        "deployment_missing": False,
        "status": "Pending"
    }

    try:

        # --------------------------------------------------
        # 1. Determine whether scaling needs to be undone
        # --------------------------------------------------

        if not step_result["scale_updated"]:
            result["status"] = "Completed"
            return result, None

        if type(original_replicas) is not int or original_replicas < 0:
            result["status"] = "Failed"
            return result, "Invalid original replica count"

        if not deployment_uid:
            result["status"] = "Failed"
            return result, "Missing original Deployment UID"

        apps_api = API["apps"]

        # --------------------------------------------------
        # 2. Retrieve the original Deployment
        # --------------------------------------------------

        deployment, error = read_namespaced_deployment(
            vi=apps_api,
            name=deployment_name,
            namespace=namespace
        )

        if error:

            # Deployment may have been deleted during Tier 3.
            if get_api_error_status(error) == 404:
                result["deployment_missing"] = True
                result["status"] = "Completed"
                return result, None

            result["status"] = "Failed"
            return result, error

        # Do not modify a replacement Deployment.
        if deployment.metadata.uid != deployment_uid:
            result["status"] = "Failed"
            return result, "Deployment UID does not match original UID"

        # --------------------------------------------------
        # 3. Retrieve the current Deployment scale
        # --------------------------------------------------

        scale, error = read_namespaced_deployment_scale(
            vi=apps_api,
            name=deployment_name,
            namespace=namespace
        )

        if error:

            if get_api_error_status(error) == 404:
                result["deployment_missing"] = True
                result["status"] = "Completed"
                return result, None

            result["status"] = "Failed"
            return result, error

        # Ensure the Deployment has not changed.
        if scale.metadata.uid != deployment_uid:
            result["status"] = "Failed"
            return result, "Deployment changed while reading its scale"

        current_replicas = scale.spec.replicas

        if current_replicas is None:
            current_replicas = deployment.spec.replicas

        if current_replicas is None:
            result["status"] = "Failed"
            return result, "Could not determine current replica count"

        result["previous_replicas"] = current_replicas

        result["observed_replicas"] = (
            scale.status.replicas
            if scale.status is not None else None
        )

        # --------------------------------------------------
        # 4. Check whether restoration is necessary
        # --------------------------------------------------

        if current_replicas == original_replicas:

            result["restored_replicas"] = current_replicas
            result["scale_restored"] = True
            result["status"] = "Completed"

            return result, None

        # Do not restore replicas while deletion is in progress.
        if deployment.metadata.deletion_timestamp is not None:
            result["status"] = "Failed"
            return result, "Deployment deletion is still in progress"

        # --------------------------------------------------
        # 5. Restore the original desired replica count
        # --------------------------------------------------

        patch_result, error = patch_namespaced_deployment_scale(
            vi=apps_api,
            name=deployment_name,
            namespace=namespace,
            body={
                "metadata": {
                    "resourceVersion": scale.metadata.resource_version
                },
                "spec": {
                    "replicas": original_replicas
                }
            }
        )

        if error:

            if get_api_error_status(error) == 404:
                result["deployment_missing"] = True
                result["status"] = "Completed"
                return result, None

            result["status"] = "Failed"
            return result, error

        result["scale_updated"] = True

        # --------------------------------------------------
        # 6. Verify restored Deployment scale
        # --------------------------------------------------

        updated, error = read_namespaced_deployment_scale(
            vi=apps_api,
            name=deployment_name,
            namespace=namespace
        )

        if error:

            if get_api_error_status(error) == 404:
                result["deployment_missing"] = True
                result["status"] = "Completed"
                return result, None

            result["status"] = "Verification Failed"
            return result, error

        # Verify that the Deployment UID has not changed.
        if updated.metadata.uid != deployment_uid:
            result["status"] = "Verification Failed"
            return result, "Deployment UID changed during rollback"

        result["restored_replicas"] = updated.spec.replicas

        result["observed_replicas"] = (
            updated.status.replicas
            if updated.status is not None else None
        )

        # Verify that the original replica count was restored.
        if updated.spec.replicas != original_replicas:

            result["status"] = "Verification Failed"

            return result, (
                f"Requested restoration to {original_replicas} replicas, "
                f"but the Deployment currently specifies "
                f"{updated.spec.replicas}"
            )

        # --------------------------------------------------
        # 7. Mark de-escalation completed
        # --------------------------------------------------

        result["scale_restored"] = True
        result["status"] = "Completed"

        return result, None

    except Exception as error:

        result["status"] = (
            "Partial Failure"
            if result["scale_updated"] else "Failed"
        )

        return result, str(error)