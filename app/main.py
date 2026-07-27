import os
import sys
from tkinter import Tk

# Ensure project root is importable so the GUI can import `net.*`
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from gui import RSAGUI

if __name__ == "__main__":
    root = Tk()
    app = RSAGUI(root)
    root.mainloop()
