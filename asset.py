from dataclasses import dataclass

@dataclass
class Asset:
    id: str
    type: str
    exposed: bool
    sensitivity: int

    def __init__(self, data: dict):
        self.id = data["id"]
        self.type = data["type"]
        self.exposed = data["exposed"]
        self.sensitivity = data["sensitivity"]