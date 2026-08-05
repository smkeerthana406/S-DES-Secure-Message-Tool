import tkinter as tk
from tkinter import messagebox, scrolledtext

# =========================================================
# S-DES SECURE MESSAGE TOOL
# LEAF GREEN + BLACK THEME
# =========================================================

# =========================================================
# COLOURS
# =========================================================

BLACK = "#000000"
BG = "#050805"
CARD = "#0B120B"
INPUT_BG = "#020502"

LEAF_GREEN = "#7CFC00"
LIGHT_GREEN = "#B6FF8A"
TEXT = "#F1FFE8"
MUTED = "#8FA58F"
BORDER = "#245C28"
RED = "#FF4D4D"

# =========================================================
# S-DES CONSTANTS
# =========================================================

P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8 = [6, 3, 7, 4, 8, 5, 10, 9]

IP = [2, 6, 3, 1, 4, 8, 5, 7]
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]

EP = [4, 1, 2, 3, 2, 3, 4, 1]
P4 = [2, 4, 3, 1]

S0 = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2]
]

S1 = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3]
]

# =========================================================
# BASIC FUNCTIONS
# =========================================================

def permute(bits, table):
    return "".join(bits[i - 1] for i in table)


def left_shift(bits, count):
    return bits[count:] + bits[:count]


def xor(a, b):
    return "".join(
        "1" if x != y else "0"
        for x, y in zip(a, b)
    )


def sbox_lookup(bits, sbox):
    row = int(bits[0] + bits[3], 2)
    col = int(bits[1] + bits[2], 2)

    return format(
        sbox[row][col],
        "02b"
    )

# =========================================================
# KEY GENERATION
# =========================================================

def generate_keys(key):

    p10 = permute(key, P10)

    left_original = p10[:5]
    right_original = p10[5:]

    left = left_shift(
        left_original,
        1
    )

    right = left_shift(
        right_original,
        1
    )

    left_shift1 = left
    right_shift1 = right

    k1 = permute(
        left + right,
        P8
    )

    left = left_shift(
        left,
        2
    )

    right = left_shift(
        right,
        2
    )

    left_shift2 = left
    right_shift2 = right

    k2 = permute(
        left + right,
        P8
    )

    details = {
        "p10": p10,
        "left_original": left_original,
        "right_original": right_original,
        "left_shift1": left_shift1,
        "right_shift1": right_shift1,
        "left_shift2": left_shift2,
        "right_shift2": right_shift2
    }

    return k1, k2, details

# =========================================================
# F FUNCTION
# =========================================================

def fk_details(bits, key):

    left = bits[:4]
    right = bits[4:]

    expanded = permute(
        right,
        EP
    )

    xor_key = xor(
        expanded,
        key
    )

    left_sbox = sbox_lookup(
        xor_key[:4],
        S0
    )

    right_sbox = sbox_lookup(
        xor_key[4:],
        S1
    )

    sbox_output = (
        left_sbox +
        right_sbox
    )

    p4_output = permute(
        sbox_output,
        P4
    )

    new_left = xor(
        left,
        p4_output
    )

    result = (
        new_left +
        right
    )

    details = {
        "left": left,
        "right": right,
        "expanded": expanded,
        "xor_key": xor_key,
        "sbox_output": sbox_output,
        "p4": p4_output,
        "result": result
    }

    return result, details

# =========================================================
# ENCRYPTION
# =========================================================

def encrypt_details(plaintext, k1, k2):

    initial = permute(
        plaintext,
        IP
    )

    round1, r1 = fk_details(
        initial,
        k1
    )

    swapped = (
        round1[4:] +
        round1[:4]
    )

    round2, r2 = fk_details(
        swapped,
        k2
    )

    ciphertext = permute(
        round2,
        IP_INV
    )

    return {
        "plaintext": plaintext,
        "initial": initial,
        "round1": r1,
        "after_round1": round1,
        "swap": swapped,
        "round2": r2,
        "after_round2": round2,
        "ciphertext": ciphertext
    }

# =========================================================
# DECRYPTION
# =========================================================

def decrypt_details(ciphertext, k1, k2):

    initial = permute(
        ciphertext,
        IP
    )

    round1, r1 = fk_details(
        initial,
        k2
    )

    swapped = (
        round1[4:] +
        round1[:4]
    )

    round2, r2 = fk_details(
        swapped,
        k1
    )

    plaintext = permute(
        round2,
        IP_INV
    )

    return {
        "ciphertext": ciphertext,
        "initial": initial,
        "round1": r1,
        "after_round1": round1,
        "swap": swapped,
        "round2": r2,
        "after_round2": round2,
        "plaintext": plaintext
    }

# =========================================================
# DETAILS DISPLAY
# =========================================================

def add_line(text="", tag=None):

    if tag:
        details_box.insert(
            tk.END,
            text,
            tag
        )
    else:
        details_box.insert(
            tk.END,
            text
        )

# =========================================================
# ENCRYPT BUTTON
# =========================================================

def encrypt_message():

    plaintext = plaintext_entry.get().strip()
    key = key_entry.get().strip()

    # Validate plaintext
    if len(plaintext) != 8 or any(
        bit not in "01"
        for bit in plaintext
    ):

        messagebox.showerror(
            "Invalid Plaintext",
            "Please enter exactly 8 binary bits.\n\n"
            "Example: 10101010"
        )

        plaintext_entry.focus()
        return

    # Validate key
    if len(key) != 10 or any(
        bit not in "01"
        for bit in key
    ):

        messagebox.showerror(
            "Invalid Secret Key",
            "Please enter exactly 10 binary bits.\n\n"
            "Example: 1010000010"
        )

        key_entry.focus()
        return

    # Generate keys
    k1, k2, key_details = generate_keys(
        key
    )

    # Encryption
    enc = encrypt_details(
        plaintext,
        k1,
        k2
    )

    ciphertext = enc["ciphertext"]

    # Decryption verification
    dec = decrypt_details(
        ciphertext,
        k1,
        k2
    )

    decrypted = dec["plaintext"]

    # Display K1
    k1_value.config(
        text=k1
    )

    # Display K2
    k2_value.config(
        text=k2
    )

    # Display ciphertext
    cipher_value.config(
        text=ciphertext
    )

    # Display decrypted text
    decrypted_value.config(
        text=decrypted
    )

    # Clear previous details
    details_box.delete(
        "1.0",
        tk.END
    )

    # =====================================================
    # HEADER
    # =====================================================

    add_line(
        "S-DES SECURE MESSAGE TOOL\n",
        "main_heading"
    )

    add_line(
        "Simplified Data Encryption Standard\n"
    )

    add_line(
        "====================================================\n\n"
    )

    # =====================================================
    # INPUT
    # =====================================================

    add_line(
        "INPUT DETAILS\n",
        "section"
    )

    add_line(
        "----------------------------------------------------\n"
    )

    add_line(
        f"8-bit Plaintext   : {plaintext}\n"
    )

    add_line(
        f"10-bit Secret Key : {key}\n\n"
    )

    # =====================================================
    # KEY GENERATION
    # =====================================================

    add_line(
        "KEY GENERATION\n",
        "section"
    )

    add_line(
        "----------------------------------------------------\n"
    )

    add_line(
        f"Original Key : {key}\n"
    )

    add_line(
        f"P10          : {key_details['p10']}\n"
    )

    add_line(
        f"Left Half    : {key_details['left_original']}\n"
    )

    add_line(
        f"Right Half   : {key_details['right_original']}\n\n"
    )

    add_line(
        "After Left Shift 1\n",
        "round"
    )

    add_line(
        f"Left         : {key_details['left_shift1']}\n"
    )

    add_line(
        f"Right        : {key_details['right_shift1']}\n"
    )

    add_line(
        f"K1           : {k1}\n\n"
    )

    add_line(
        "After Left Shift 2\n",
        "round"
    )

    add_line(
        f"Left         : {key_details['left_shift2']}\n"
    )

    add_line(
        f"Right        : {key_details['right_shift2']}\n"
    )

    add_line(
        f"K2           : {k2}\n\n"
    )

    # =====================================================
    # ENCRYPTION
    # =====================================================

    add_line(
        "ENCRYPTION\n",
        "section"
    )

    add_line(
        "----------------------------------------------------\n"
    )

    add_line(
        f"Plaintext           : {plaintext}\n"
    )

    add_line(
        f"Initial Permutation : {enc['initial']}\n\n"
    )

    # Round 1
    r1 = enc["round1"]

    add_line(
        "ROUND 1 [K1]\n",
        "round"
    )

    add_line(
        f"Left                : {r1['left']}\n"
    )

    add_line(
        f"Right               : {r1['right']}\n"
    )

    add_line(
        f"Expanded Right      : {r1['expanded']}\n"
    )

    add_line(
        f"XOR with K1         : {r1['xor_key']}\n"
    )

    add_line(
        f"S-Box Output        : {r1['sbox_output']}\n"
    )

    add_line(
        f"P4 Output           : {r1['p4']}\n"
    )

    add_line(
        f"Round 1 Result      : {r1['result']}\n\n"
    )

    # Swap
    add_line(
        "SWAP\n",
        "round"
    )

    add_line(
        f"After Swap          : {enc['swap']}\n\n"
    )

    # Round 2
    r2 = enc["round2"]

    add_line(
        "ROUND 2 [K2]\n",
        "round"
    )

    add_line(
        f"Left                : {r2['left']}\n"
    )

    add_line(
        f"Right               : {r2['right']}\n"
    )

    add_line(
        f"Expanded Right      : {r2['expanded']}\n"
    )

    add_line(
        f"XOR with K2         : {r2['xor_key']}\n"
    )

    add_line(
        f"S-Box Output        : {r2['sbox_output']}\n"
    )

    add_line(
        f"P4 Output           : {r2['p4']}\n"
    )

    add_line(
        f"Round 2 Result      : {r2['result']}\n\n"
    )

    add_line(
        f"Ciphertext          : {ciphertext}\n\n"
    )

    # =====================================================
    # DECRYPTION
    # =====================================================

    add_line(
        "DECRYPTION VERIFICATION\n",
        "section"
    )

    add_line(
        "----------------------------------------------------\n"
    )

    add_line(
        f"Ciphertext          : {ciphertext}\n"
    )

    add_line(
        f"Initial Permutation : {dec['initial']}\n\n"
    )

    # Decryption Round 1
    dr1 = dec["round1"]

    add_line(
        "ROUND 1 [K2]\n",
        "round"
    )

    add_line(
        f"Left                : {dr1['left']}\n"
    )

    add_line(
        f"Right               : {dr1['right']}\n"
    )

    add_line(
        f"Expanded Right      : {dr1['expanded']}\n"
    )

    add_line(
        f"XOR with K2         : {dr1['xor_key']}\n"
    )

    add_line(
        f"S-Box Output        : {dr1['sbox_output']}\n"
    )

    add_line(
        f"P4 Output           : {dr1['p4']}\n"
    )

    add_line(
        f"Round 1 Result      : {dr1['result']}\n\n"
    )

    # Decryption Swap
    add_line(
        "SWAP\n",
        "round"
    )

    add_line(
        f"After Swap          : {dec['swap']}\n\n"
    )

    # Decryption Round 2
    dr2 = dec["round2"]

    add_line(
        "ROUND 2 [K1]\n",
        "round"
    )

    add_line(
        f"Left                : {dr2['left']}\n"
    )

    add_line(
        f"Right               : {dr2['right']}\n"
    )

    add_line(
        f"Expanded Right      : {dr2['expanded']}\n"
    )

    add_line(
        f"XOR with K1         : {dr2['xor_key']}\n"
    )

    add_line(
        f"S-Box Output        : {dr2['sbox_output']}\n"
    )

    add_line(
        f"P4 Output           : {dr2['p4']}\n"
    )

    add_line(
        f"Round 2 Result      : {dr2['result']}\n\n"
    )

    add_line(
        f"Decrypted Plaintext : {decrypted}\n\n"
    )

    # =====================================================
    # VERIFICATION
    # =====================================================

    if decrypted == plaintext:

        status_value.config(
            text="✓ ENCRYPTION & DECRYPTION SUCCESSFUL",
            fg=LEAF_GREEN
        )

        add_line(
            "✓ ENCRYPTION & DECRYPTION SUCCESSFUL\n",
            "success"
        )

    else:

        status_value.config(
            text="✗ VERIFICATION FAILED",
            fg=RED
        )

        add_line(
            "✗ VERIFICATION FAILED\n",
            "error"
        )


# =========================================================
# CLEAR
# =========================================================

def clear_all():

    plaintext_entry.delete(
        0,
        tk.END
    )

    key_entry.delete(
        0,
        tk.END
    )

    k1_value.config(
        text="---"
    )

    k2_value.config(
        text="---"
    )

    cipher_value.config(
        text="---"
    )

    decrypted_value.config(
        text="---"
    )

    status_value.config(
        text="Ready for encryption",
        fg=MUTED
    )

    details_box.delete(
        "1.0",
        tk.END
    )

    plaintext_entry.focus()


# =========================================================
# ABOUT WINDOW
# =========================================================

def show_about():

    about = tk.Toplevel(root)

    about.title(
        "About S-DES"
    )

    about.geometry(
        "520x500"
    )

    about.configure(
        bg=BG
    )

    about.resizable(
        False,
        False
    )

    tk.Label(
        about,
        text="S-DES",
        font=("Arial", 28, "bold"),
        bg=BG,
        fg=LEAF_GREEN
    ).pack(
        pady=(25, 5)
    )

    tk.Label(
        about,
        text="SIMPLIFIED DATA ENCRYPTION STANDARD",
        font=("Arial", 11, "bold"),
        bg=BG,
        fg=LIGHT_GREEN
    ).pack()

    info = (
        "S-DES Secure Message Tool\n\n"
        "This project demonstrates:\n\n"
        "• 10-bit Secret Key\n"
        "• P10 and P8 Permutation\n"
        "• K1 and K2 Key Generation\n"
        "• Initial Permutation\n"
        "• Expansion / Permutation\n"
        "• XOR Operation\n"
        "• S-Box Substitution\n"
        "• P4 Permutation\n"
        "• Encryption\n"
        "• Decryption\n"
        "• Verification\n"
    )

    tk.Label(
        about,
        text=info,
        font=("Arial", 11),
        justify="left",
        bg=CARD,
        fg=TEXT,
        padx=25,
        pady=25
    ).pack(
        padx=30,
        pady=25
    )

    tk.Button(
        about,
        text="CLOSE",
        font=("Arial", 10, "bold"),
        bg=LEAF_GREEN,
        fg=BLACK,
        activebackground=LIGHT_GREEN,
        relief="flat",
        cursor="hand2",
        padx=35,
        pady=10,
        command=about.destroy
    ).pack()


# =========================================================
# MAIN WINDOW
# =========================================================

root = tk.Tk()

root.title(
    "S-DES Secure Message Tool"
)

root.geometry(
    "950x900"
)

root.configure(
    bg=BG
)

root.resizable(
    False,
    False
)

# =========================================================
# NAVIGATION BAR
# =========================================================

nav = tk.Frame(
    root,
    bg=BLACK,
    height=55
)

nav.pack(
    fill="x"
)

tk.Label(
    nav,
    text="S-DES",
    font=("Arial", 17, "bold"),
    bg=BLACK,
    fg=LEAF_GREEN
).pack(
    side="left",
    padx=25,
    pady=13
)

tk.Button(
    nav,
    text="EXIT",
    font=("Arial", 10, "bold"),
    bg=BLACK,
    fg=RED,
    activebackground=CARD,
    activeforeground=RED,
    relief="flat",
    cursor="hand2",
    command=root.destroy
).pack(
    side="right",
    padx=15
)

tk.Button(
    nav,
    text="ABOUT",
    font=("Arial", 10, "bold"),
    bg=BLACK,
    fg=LIGHT_GREEN,
    activebackground=CARD,
    activeforeground=LEAF_GREEN,
    relief="flat",
    cursor="hand2",
    command=show_about
).pack(
    side="right",
    padx=10
)

# =========================================================
# TITLE
# =========================================================

tk.Label(
    root,
    text="S-DES SECURE MESSAGE TOOL",
    font=("Arial", 24, "bold"),
    bg=BG,
    fg=LEAF_GREEN
).pack(
    pady=(25, 5)
)

tk.Label(
    root,
    text="Simplified Data Encryption Standard Step-by-Step Security Tool",
    font=("Arial", 10),
    bg=BG,
    fg=MUTED
).pack(
    pady=(0, 20)
)

# =========================================================
# INPUT CARD
# =========================================================

input_card = tk.Frame(
    root,
    bg=CARD,
    highlightbackground=BORDER,
    highlightthickness=1
)

input_card.pack(
    padx=40,
    fill="x"
)

tk.Label(
    input_card,
    text="INPUT DETAILS",
    font=("Arial", 13, "bold"),
    bg=CARD,
    fg=LIGHT_GREEN
).grid(
    row=0,
    column=0,
    columnspan=2,
    sticky="w",
    padx=25,
    pady=15
)

tk.Label(
    input_card,
    text="8-bit Plaintext",
    font=("Arial", 11, "bold"),
    bg=CARD,
    fg=TEXT
).grid(
    row=1,
    column=0,
    sticky="w",
    padx=25,
    pady=8
)

# EMPTY - USER WILL ENTER PLAINTEXT

plaintext_entry = tk.Entry(
    input_card,
    font=("Consolas", 13, "bold"),
    bg=INPUT_BG,
    fg=LEAF_GREEN,
    insertbackground=LEAF_GREEN,
    relief="flat",
    width=30
)

plaintext_entry.grid(
    row=1,
    column=1,
    padx=25,
    pady=8
)

tk.Label(
    input_card,
    text="10-bit Secret Key",
    font=("Arial", 11, "bold"),
    bg=CARD,
    fg=TEXT
).grid(
    row=2,
    column=0,
    sticky="w",
    padx=25,
    pady=8
)

# EMPTY - USER WILL ENTER SECRET KEY

key_entry = tk.Entry(
    input_card,
    font=("Consolas", 13, "bold"),
    bg=INPUT_BG,
    fg=LEAF_GREEN,
    insertbackground=LEAF_GREEN,
    relief="flat",
    width=30
)

key_entry.grid(
    row=2,
    column=1,
    padx=25,
    pady=(8, 20)
)

# =========================================================
# BUTTONS
# =========================================================

button_frame = tk.Frame(
    root,
    bg=BG
)

button_frame.pack(
    pady=18
)

tk.Button(
    button_frame,
    text="ENCRYPT & VERIFY",
    font=("Arial", 11, "bold"),
    bg=LEAF_GREEN,
    fg=BLACK,
    activebackground=LIGHT_GREEN,
    activeforeground=BLACK,
    relief="flat",
    cursor="hand2",
    padx=25,
    pady=11,
    command=encrypt_message
).pack(
    side="left",
    padx=8
)

tk.Button(
    button_frame,
    text="CLEAR",
    font=("Arial", 11, "bold"),
    bg=CARD,
    fg=LEAF_GREEN,
    activebackground=BORDER,
    activeforeground=LEAF_GREEN,
    relief="flat",
    cursor="hand2",
    padx=25,
    pady=11,
    command=clear_all
).pack(
    side="left",
    padx=8
)

# =========================================================
# RESULT CARD
# =========================================================

result_card = tk.Frame(
    root,
    bg=CARD,
    highlightbackground=BORDER,
    highlightthickness=1
)

result_card.pack(
    padx=40,
    fill="x"
)

tk.Label(
    result_card,
    text="RESULT",
    font=("Arial", 13, "bold"),
    bg=CARD,
    fg=LIGHT_GREEN
).grid(
    row=0,
    column=0,
    columnspan=4,
    pady=12
)

# K1

tk.Label(
    result_card,
    text="K1",
    font=("Arial", 10, "bold"),
    bg=CARD,
    fg=MUTED
).grid(
    row=1,
    column=0,
    padx=15
)

k1_value = tk.Label(
    result_card,
    text="---",
    font=("Consolas", 14, "bold"),
    bg=CARD,
    fg=LEAF_GREEN
)

k1_value.grid(
    row=2,
    column=0,
    padx=15,
    pady=(5, 15)
)

# K2

tk.Label(
    result_card,
    text="K2",
    font=("Arial", 10, "bold"),
    bg=CARD,
    fg=MUTED
).grid(
    row=1,
    column=1,
    padx=15
)

k2_value = tk.Label(
    result_card,
    text="---",
    font=("Consolas", 14, "bold"),
    bg=CARD,
    fg=LEAF_GREEN
)

k2_value.grid(
    row=2,
    column=1,
    padx=15,
    pady=(5, 15)
)

# Ciphertext

tk.Label(
    result_card,
    text="CIPHERTEXT",
    font=("Arial", 10, "bold"),
    bg=CARD,
    fg=MUTED
).grid(
    row=1,
    column=2,
    padx=15
)

cipher_value = tk.Label(
    result_card,
    text="---",
    font=("Consolas", 14, "bold"),
    bg=CARD,
    fg=LEAF_GREEN
)

cipher_value.grid(
    row=2,
    column=2,
    padx=15,
    pady=(5, 15)
)

# Decrypted

tk.Label(
    result_card,
    text="DECRYPTED",
    font=("Arial", 10, "bold"),
    bg=CARD,
    fg=MUTED
).grid(
    row=1,
    column=3,
    padx=15
)

decrypted_value = tk.Label(
    result_card,
    text="---",
    font=("Consolas", 14, "bold"),
    bg=CARD,
    fg=LEAF_GREEN
)

decrypted_value.grid(
    row=2,
    column=3,
    padx=15,
    pady=(5, 15)
)

# =========================================================
# STATUS
# =========================================================

status_value = tk.Label(
    root,
    text="Ready for encryption",
    font=("Arial", 11, "bold"),
    bg=BG,
    fg=MUTED
)

status_value.pack(
    pady=12
)

# =========================================================
# STEP-BY-STEP PROCESS
# =========================================================

tk.Label(
    root,
    text="STEP-BY-STEP PROCESS",
    font=("Arial", 13, "bold"),
    bg=BG,
    fg=LIGHT_GREEN
).pack(
    pady=(3, 8)
)

details_box = scrolledtext.ScrolledText(
    root,
    width=110,
    height=20,
    font=("Consolas", 9),
    bg=INPUT_BG,
    fg=TEXT,
    insertbackground=LEAF_GREEN,
    relief="flat",
    highlightbackground=BORDER,
    highlightthickness=1
)

details_box.pack(
    padx=40,
    pady=(0, 15)
)

# =========================================================
# TEXT STYLES
# =========================================================

details_box.tag_config(
    "main_heading",
    foreground=LEAF_GREEN,
    font=("Consolas", 13, "bold")
)

details_box.tag_config(
    "section",
    foreground=LIGHT_GREEN,
    font=("Consolas", 11, "bold")
)

details_box.tag_config(
    "round",
    foreground=LEAF_GREEN,
    font=("Consolas", 10, "bold")
)

details_box.tag_config(
    "success",
    foreground=LEAF_GREEN,
    font=("Consolas", 11, "bold")
)

details_box.tag_config(
    "error",
    foreground=RED,
    font=("Consolas", 11, "bold")
)

# =========================================================
# START APPLICATION
# =========================================================

plaintext_entry.focus()

root.mainloop()