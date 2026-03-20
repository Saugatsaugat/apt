from pathlib import Path

class FilePaths:
    FILE_SIZE = 10000000
    PROJECT_ROOT = Path(__file__).resolve().parents[3]
    FOLDER_PATH = PROJECT_ROOT / "My Thesis Research" / "apt" / "static" / "dataset" / f"size_{FILE_SIZE}"