AUTH_EXPLANATIONS = {
    "none": "No authentication is required to access the resource. Any client that can reach the endpoint is trusted by default.",
    "jwt": "Clients authenticate by presenting a signed JWT. JWTs are bearer tokens, so anyone who obtains one can use it, and long-lived tokens significantly increase the impact of a leak. Revocation is difficult, and common issues like weak signing keys, algorithm confusion, or insecure storage (e.g., browser localStorage) further increase risk.",
    "api_key": "An API key is a static secret used to authenticate requests, typically identifying an application rather than a user. Its main risks are that keys are often long-lived, over-privileged, and frequently leaked through source code, logs, or client-side usage, making misuse hard to detect and contain.",
    "service_account": "A service account is a dedicated machine identity used for service-to-service authentication, often with role-based and short-lived credentials. While generally more secure, risks remain if permissions are overly broad or the account is compromised, potentially granting wide system access.",
}

def explain_path(graph, path):
    explanations = []

    for i in range(len(path) - 1):
        source= path[i]
        destination = path[i + 1]
        edge = graph[source][destination]
        reason = AUTH_EXPLANATIONS.get(edge["auth"], "unknown trust mechanism")

        explanations.append(
            f"- From {source} to {destination}: {reason}"
        )

    final_asset = graph.nodes[path[-1]]["asset"]
    explanations.append(
        f"- Impact: {path[-1]} has sensitivity {final_asset.sensitivity}"
    )

    return explanations