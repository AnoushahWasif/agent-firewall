import sys
from pathlib import Path

# The notebook's code is a folder, not an installed package: make `import tinygpt` work here.
sys.path.insert(0, str(Path(__file__).parent))
