from dataclasses import dataclass

@dataclass
class Access:
    from_asset: str
    to_asset: str
    auth: str

    def __init__(self, data: dict):
        self.from_asset = data["from_asset"]
        self.to_asset = data["to_asset"]
        self.auth = data["auth"]