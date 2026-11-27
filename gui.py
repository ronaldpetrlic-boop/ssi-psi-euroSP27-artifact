import tkinter as tk
from tkinter import ttk
from tkinter import filedialog as fd
import json
from basic_logger import logger
from peer_agent import PeerAgent

logger = logger.getLogger(__name__)

class GUI():
    """
    Summary: creates a tkinter-based graphical UI to demonstrate the agent's functionality.
    Allows for requesting credentials from a wallet to creating a verifiable presentation and sending invitations.
    Shows if another peer has answered the invitations and runs the PSI. 
    Shows the PSI results as well as the authentication results of the verifiable presentation and 
    the matching disclosures (matches between two peers).
    """

    def __init__(self, root):

        #self.root = root.geometry("500x500")

        # build the UI.
        
        self.peer = PeerAgent()
        self.root = root
        self.root_width = self.root.winfo_screenwidth()
        self.root_heigt = self.root.winfo_screenheight()

        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(0, weight=1)

        self.root.grid_columnconfigure(1, weight=1)
        self.root.grid_rowconfigure(0, weight=1)
        self.root.grid_rowconfigure(1, weight=1)

        #self.start_agent_btn = tk.Button(self.root, text="Restart agent", command=self.restart_agent)
        #self.start_agent_btn.grid(row=0, column=3, sticky="w", columnspan=2)

        self.did_lbl = tk.Label(self.root, text="My identifier (DID): " + self.peer.my_did, wraplength=200, bg="lightblue")
        self.did_lbl.grid(row=1,  column=1,  padx=10,  pady=5)

        self.listbox_did_select = tk.Listbox(self.root, selectmode=tk.SINGLE, height=3, width=20)
        self.listbox_did_select.grid(row=0, column=0, padx=10, pady=5)

        self.did_btn = tk.Button(self.root, text="1. Select DID", command=self.select_did, state="disabled")
        self.did_btn.grid(row=1, column=0, padx=10,  pady=5)

        self.top_frame = tk.Frame(self.root)
        self.top_frame.grid(row=0,  column=1,  padx=10,  pady=5)
        self.label_status = tk.Label(self.top_frame, text="Connected to another peer?")
        self.label_status.pack()
        self.label_status = tk.Label(self.top_frame, text="No", bg="#FF7256")
        self.label_status.pack()

        self.set_connection_status()

        self.progressbar = ttk.Progressbar(self.top_frame,mode="indeterminate")
        self.progressbar.pack()
        self.progressbar.start()

        self.other_did_lbl = tk.Label(self.root, text="Other peer identifier (DID): " + self.peer.other_did, wraplength=200, bg="lightblue")
        self.other_did_lbl.grid(row=0,  column=2,  padx=10,  pady=5)

        self.frame_load = tk.Frame(self.root)
        self.frame_load.grid(row=2,  column=0,  padx=10,  pady=5, sticky="nsew")
        self.load_iss_btn = tk.Button(self.frame_load, text="2. Load Issuance from Wallet", command=self.load_my_issuance, justify="left", state="disabled")
        self.load_iss_btn.pack()
        self.clear_disclosures_btn = tk.Button(self.frame_load, text="2. Delete Issuance", command=self.delete_disclosure_list, state="disabled")
        self.clear_disclosures_btn.pack()

        self.frame_loaded_box = tk.Frame(self.root)
        self.frame_loaded_box.grid(row=1,  column=1,  padx=10,  pady=5)

        self.frame_build_vp = tk.Frame(self.root)
        self.frame_build_vp.grid(row=2,  column=1,  padx=10,  pady=5, sticky="nsew")
        self.label_select = tk.Label(self.frame_build_vp, text="Selected credential:", justify="left")
        self.label_select.grid(row=0, column=0, padx=5,pady=5, sticky="nsew")
        
        self.listbox_select = tk.Listbox(self.frame_build_vp, selectmode=tk.MULTIPLE, height=10, width=50)
        self.listbox_select.grid(row=1, column=0, padx=5,pady=5, sticky="nsew")

        self.frame_selected_vp = tk.Frame(self.root)
        self.frame_selected_vp.grid(row=3,  column=1,  padx=10,  pady=5, sticky="nsew")
        self.frame_selected_vp.grid_rowconfigure(3, weight=1)
        self.frame_selected_vp.grid_columnconfigure(1, weight=1)
        
        self.build_vp_btn = tk.Button(self.root, text="3. Build Verifiable Presentation", command=self.build_vp, state="disabled")
        self.build_vp_btn.grid(row=3,  column=0,  padx=10,  pady=5)
        
        self.label_selected = tk.Label(self.frame_selected_vp, text="Selected for presentation:", justify="left")
        self.label_selected.grid(row=0,  column=0,  padx=10,  pady=5, sticky="nsew")

        self.selected_disclosures = tk.Text(self.frame_selected_vp, height=10, width=50)
        self.selected_disclosures.grid(row=1,  column=0,  padx=10,  pady=5, sticky="nsew")

        self.frame_matches_text = tk.Frame(self.root)
        self.frame_matches_text.grid(row=4,  column=1,  padx=10,  pady=5, sticky="nsew")
        self.start_btn = tk.Button(self.frame_matches_text, text="4. Send Invitations", command=self.start_invite, state="disabled")
        self.start_btn.pack()

        self.frame_matches_text = tk.Frame(self.root)
        self.frame_matches_text.grid(row=2,  column=2,  padx=10,  pady=5)

        self.label_other_peer = tk.Label(self.frame_matches_text, text="Your matches with the other peer:", justify="left")
        self.label_other_peer.pack()
        self.text_other_peer = tk.Text(self.frame_matches_text, height=10, width=50)
        self.text_other_peer.pack()

        self.frame_status = tk.Frame(self.root)
        self.frame_status.grid(row=4,  column=2,  padx=10,  pady=5)

        self.lbl_psi_status = tk.Label(self.frame_status, text="Status PSI: ", bg="#FF7256", justify="left")
        self.lbl_psi_status.pack()

        self.lbl_auth_status = tk.Label(self.frame_status, text="Status claim authentication: ", bg="#FF7256", justify="left")
        self.lbl_auth_status.pack()

        self.selected_indices = []
        self.selected_did_index = []
        self.load_dids()

        self.wait_for_psi_result()
        self.wait_for_peer()

    # def _end_blocked_port(self, port):
    #     # find PID of process who is blocking the port.
    #     lsof_result = subprocess.run(["lsof", "-i", f":{port}"], capture_output=True, text=True)
    #     output_parts = lsof_result.stdout.strip().split("\n")

    #     for part in output_parts[1:]:
    #         parts = part.split()
    #         pid = int(parts[1])
    #         try:
    #             os.kill(pid, 9)
    #             logger.debug(f"Killed previously running process on port {port}.")
    #         except Exception as e:
    #             logger.error(f"Error killing process: {e}")

    def restart_agent(self):
        #self._end_blocked_port(65432)
        del self.peer
        self.root.destroy()
        self.peer = PeerAgent()
    
    def load_dids(self):
        dids = self.peer.get_my_dids()
        if(dids):
            for i, d in enumerate(dids):
                self.listbox_did_select.insert(tk.END, f"{d}")
                if(i % 2 != 0):
                    self.listbox_did_select.itemconfig(i, bg="#F0F0F0")
        self.did_btn.config(state="active")

    def select_did(self):
        self.selected_did_index = self.listbox_did_select.curselection()
        if(self.selected_did_index):
            self.peer.set_did(self.selected_did_index[0])
        self.load_iss_btn.config(state="active")
        self.did_lbl.config(text="My selected identifier (DID): " + self.peer.my_did)

    def set_connection_status(self):
        if(self.peer.found_peer):
            self.progressbar.stop()
            self.label_status.config(text="Yes", bg="darkolivegreen2")
            self.start_btn.config(state="disabled")
        self.root.after(500, self.set_connection_status)


    # load SDJWT "credential" from filepath.
    def load_my_issuance(self):
        self.peer.get_my_presentation_from_wallet()
        self.load_disclosures_for_selection()

    # load disclosures into a listbox view element.
    def load_disclosures_for_selection(self):
        disc = []
        logger.debug("Create Disclosure List")
        self.peer.load_all_my_disclosures()
        disc.clear()
        disc = self.peer.my_disclosures
        self.listbox_select.delete(0, tk.END) # Delete for new file selection
        for i, d in enumerate(disc):
            d_list = json.loads(d) # load from string to Python list.
            self.listbox_select.insert(tk.END, f"{d_list}")
            if(i % 2 != 0):
                self.listbox_select.itemconfig(i, bg="#F0F0F0")

        self.build_vp_btn.config(state="active")
        self.clear_disclosures_btn.config(state="active")
        self.load_iss_btn.config(text="Load more issuances to compare")
    
    def delete_disclosure_list(self):
        self.clear_disclosures_btn.config(state="disabled")
        self.peer.clear_all_my_disclosures()
        self.listbox_select.delete(0, tk.END)

    def build_vp(self):
        self.selected_indices = self.listbox_select.curselection()
        logger.debug("Selected Disclosure indices: %s" % str(self.selected_indices))
        if(self.selected_indices):
            self.peer.get_selected_disclosures(self.selected_indices)
            self.peer.build_null_presentation(self.selected_indices)
            self.show_vp()
            self.start_btn.config(state="active")
    
    # zebra pattern for better readability of text boxes
    def _color_lines_of_textbox(self, lines, textbox):
        for d in range(lines):
            start = f"{d+1}.0"
            end = f"{d+1}.end"

            if(d % 2 != 0):
                textbox.tag_add("grey", start, end)
        
        textbox.tag_config("grey", background="#F0F0F0")

    def show_vp(self):
        self.selected_disclosures.delete("1.0", tk.END) # delete from line 1 character 0 to end of Text.
        logger.debug(f"My selected disclosures: {self.peer.my_selected_disclosures}")

        for d in self.peer.my_selected_disclosures:
            self.selected_disclosures.insert(tk.END, str(d)+"\n")

        # only used for styling
        self._color_lines_of_textbox(len(self.peer.my_selected_disclosures), self.selected_disclosures)

    # start broadcast thread.
    def start_invite(self):
        self.peer.start_invitation()
        self.start_btn.config(state="disabled")
        self.start_btn.config(text="Stop sending invitations")
    
    def wait_for_psi_result(self):
        if(self.peer.is_psi_done):
            self.show_matches()
            self.show_auth_status()
        self.root.after(500, self.wait_for_psi_result)

    def show_matches(self):
        self.text_other_peer.delete("1.0", tk.END) # delete content
        self.lbl_psi_status.config(text="Status PSI: finished", bg="darkolivegreen2")
        if (len(self.peer.matching_disclosures) == 0):
            self.text_other_peer.insert(tk.END, "Status PSI: No matches found")
        else:
            for i in self.peer.matching_disclosures:
                self.text_other_peer.insert(tk.END, str(i)+"\n")
            
            # only used for styling
            self._color_lines_of_textbox(len(self.peer.matching_disclosures), self.text_other_peer)
    
    def show_auth_status(self):
        if(self.peer.is_auth_successful):
            self.lbl_auth_status.config(text="Status discosure authentication: successful", bg="darkolivegreen2")
        else:
            self.lbl_auth_status.config(text="Status disclosure authentication: failed", bg="#FF7256")

    def fill_peer_did_label(self):
        self.other_did_lbl.config(text="Other Peer Identifier (DID): " + self.peer.other_did)

    def wait_for_peer(self):
        if(self.peer.other_did):
            self.fill_peer_did_label()
        self.root.after(500, self.wait_for_peer)
