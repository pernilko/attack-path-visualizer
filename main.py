from asset import Asset
from access import Access
import yaml
import networkx as nx
from scoring import score_path
from explanations import explain_path
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D

# Load system architecture from YAML file
# Create Asset and Access objects
def load_system_architecture(file_path: str):
    with open(file_path, 'r') as file:
        data = yaml.safe_load(file)

    assets = [Asset(a)  for a in data['assets']]
    connections = [Access(c) for c in data['connections']]
    assume_breach = data.get('assume_breach', None)

    return assets, connections, assume_breach


## Build directed graph based on assets and their connections
def build_graph(assets: dict, connections: list):
    graph = nx.DiGraph()

    for asset in assets:
        graph.add_node(asset.id, asset=asset)

    for connection in connections:
        graph.add_edge(connection.from_asset, connection.to_asset, auth=connection.auth)
   
    return graph


def find_attack_paths(graph: nx.DiGraph, assets: list[Asset], assume_breach=None, max_depth=7):
    paths = []

    # Identify entry points (exposed assets or predefined assumed breach)
    if assume_breach is None:
        assume_breach = [
            a.id for a in assets
            if a.exposed
        ]

    entry_points = [assume_breach]
    

    # Identify target points
    for entry in entry_points:
        for target in graph.nodes:
            if entry == target:
                continue

            # Find all simple paths from entry to target within a max depth
            # Calculate and store their scores
            for path in nx.all_simple_paths(
                graph, entry, target, cutoff=max_depth
            ):
                score = score_path(graph, path)
                paths.append((path, score))

    return sorted(paths, key=lambda x: x[1], reverse=True)


def vizualize_system_graph(graph: nx.DiGraph, filename="system_graph.png"):
    # Draw the base graph
    pos = nx.spring_layout(graph, seed=42, k=5)
    plt.figure(figsize=(12, 10))

    nx.draw(
        graph,
        pos,
        with_labels=True,
        node_size=2000,
        node_color="lightgray",
        edge_color="gray",
        arrows=True
    )

    plt.title("System Visualization")
    plt.axis("off")
    plt.savefig(filename, dpi=300, bbox_inches="tight")
    plt.close()

def vizualize_attack_paths(graph: nx.DiGraph, attack_paths, filename="attack_paths.png"):
    
    # Draw the base graph
    pos = nx.spring_layout(graph, seed=42, k=5)
    plt.figure(figsize=(12, 10))

    nx.draw(
        graph,
        pos,
        with_labels=True,
        node_size=2000,
        node_color="lightgray",
        edge_color=None,
        arrows=True,
    )
    
    colors = plt.cm.tab10.colors
    legend_elements = []

    for i, (path, score) in enumerate(attack_paths):
        edges = list(zip(path[:-1], path[1:]))
        color = colors[i % len(colors)]

        # Draw edges for this path
        nx.draw_networkx_edges(
            graph,
            pos,
            edgelist=edges,
            width=3,
            edge_color=[color]*len(edges),
            arrows=True,
            arrowsize=15,
            connectionstyle=f'arc3,rad={0.1*i}',
            min_source_margin=20,
            min_target_margin=20
        )

        # Prepare legend entry for this path with score
        legend_elements.append(
            Line2D(
                [0], [0],
                color=color,
                lw=4,
                label=f"Path {i+1} (Score: {score:.1f})"
            )
        )

    plt.legend(handles=legend_elements, loc='upper left', fontsize=10)
    plt.title("Attack Path Visualization")
    plt.axis("off")
    plt.savefig(filename, dpi=300, bbox_inches="tight")
    plt.close()


def print_attack_paths(attack_paths: list, graph: nx.DiGraph, assumed_breach=None, name="Attack Paths"):
    print(f"\n{name}:")

    if (assumed_breach):
        print(f"Assumed point of breach: {assumed_breach}\n")

    for path, score in attack_paths:
        print(f"Path: {' -> '.join(path)}, Risk score: {score}")


    ## Worst attack
    worst = attack_paths[0]
    print("\n🔥💣 Worst attack path:")
    print(" → ".join(worst[0]))
    print("Risk score:", worst[1])

    print("\nWhy this path is dangerous:")
    for line in explain_path(graph, worst[0]):
        print(line)




def run_attack_path_viz(filename: str, name: str):

    # Load system architecture, generate graph and find attack paths
    assets, connections, assume_breach = load_system_architecture(filename)
    graph = build_graph(assets, connections)
    attack_paths = find_attack_paths(graph, assets, assume_breach=assume_breach, max_depth=10)

    # Visualize system and attack paths
    vizualize_system_graph(graph, f"visualizations/{name}_system_graph.png")
    vizualize_attack_paths(graph, attack_paths, f"visualizations/{name}_attack_paths.png")
    print_attack_paths(attack_paths, graph, assumed_breach=assume_breach, name=f"Attack Paths for {name}")

# Main execution
run_attack_path_viz('system_architecture_example_simple.yaml', 'Simple_System')
