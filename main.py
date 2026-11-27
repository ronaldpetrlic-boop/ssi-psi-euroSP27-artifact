from tkinter import *
from gui import GUI

# initial entry point.
# PeerAgent will be started by the gui module.
if __name__ == "__main__":
    root = Tk()
    root.title("SSI-PSI Agent")
    app = GUI(root)
    root.mainloop()
