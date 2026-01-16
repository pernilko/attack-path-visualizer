AUTH_COST = {
    "none": 10,            # No authentication — total exposure. High risk.
    "jwt": 6,              # Bearer tokens, revocation & leakage risks. Medium risk.
    "api_key": 4,          # Static secrets, often leaked or over-scoped. Lower risk.
    "service_account": 2,  # Least-privilege, short-lived, auditable. Low risk.
}

# Calculate the score of a given attack path based on authentication methods and asset sensitivity
# Higher scores indicate higher risk
def score_path(graph, path):
    score = 0

    for i in range(len(path) - 1):
        edge = graph[path[i]][path[i+1]]
        score += AUTH_COST.get(edge["auth"], 3)

    final_node = graph.nodes[path[-1]]["asset"]
    score += final_node.sensitivity

    return score