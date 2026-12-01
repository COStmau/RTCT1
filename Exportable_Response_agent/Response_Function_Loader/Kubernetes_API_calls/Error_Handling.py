from kubernetes.client.exceptions import ApiException
from Exportable_Response_agent.Logging_Config import api_logger


def safe_api_call(func, **kwargs):

    # Log attempted API call
    api_logger.info(
        "Calling %s with arguments: %s",
        func.__name__, kwargs
    )

    try:
        result = (func(**kwargs), None)

        # Log successful API call
        api_logger.info(
            "%s succeeded",
            func.__name__
        )

        return result

    # Error handling for API exceptions
    except ApiException as e:

        api_logger.error(
            "%s failed: HTTP %s - %s",
            func.__name__, e.status, e.reason
        )

        return (None, (e, func.__name__, e.status, e.reason))

def get_api_error_status(error):
    """
    Retrieve the HTTP status code from an API error.

    Supports both safe_api_call error tuples and
    direct exception objects.
    """

    if isinstance(error, tuple) and len(error) >= 3:
        return error[2]

    return getattr(error, "status", None)