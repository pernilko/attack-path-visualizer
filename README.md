## Getting started

### Prerequisites

- python
- pip

### 1. Create virtual env and activate it

```
python3 -m venv venv
source venv/bin/activate
```

### 2. Install dependencies in the virtual env
```
pip install pyyaml networkx matplotlib
```

### Run the visualizer

Create a YAML file that contains the system architecture. 
 - You can alter the `system_architecture_example_simple.yaml`file to match the system you want to assess.

Next, run the script from the root of the project

`python3 main.py`

When completed, the result should be outputted in the terminal. There should also be visualizations in the `visualizations`-folder which illustrate the attack path along with a risk score. 
