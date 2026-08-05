import tkinter as tk
from tkinter import messagebox, scrolledtext

from sdes import generate_keys
from encrypt import encryption_details
from decrypt import decryption_details


# =====================================================
# COLORS
# =====================================================

BG = "#0F172A"
CARD = "#1E293B"
CARD2 = "#273449"
TEXT = "#F8FAFC"
MUTED = "#94A3B8"
ACCENT = "#8B5CF6"
ACCENT_DARK = "#6D28D9"
SUCCESS = "#22C55E"
DANGER = "#EF4444"
INPUT_BG = "#111827"
BORDER = "#475569"


# =====================================================
# ENCRYPTION
# =====================================================

def encrypt_message():

    plaintext = plaintext_entry.get().strip()
    key = key_entry.get().strip()

    # Validate plaintext
    if len(plaintext) != 8 or any(bit not in "01" for bit in plaintext):
        messagebox.showerror(
            "Invalid Plaintext",
            "Please enter exactly 8 binary bits.\nExample: 10101010"
        )
        return

    # Validate key
    if len(key) != 10 or any(bit not in "01" for bit in key):
        messagebox.showerror(
            "Invalid Key",
            "Please enter exactly 10 binary bits.\nExample: 1010000010"
        )
        return

    # Generate K1 and K2
    k1, k2 = generate_keys(key)

    # Encryption
    enc = encryption_details(plaintext, k1, k2)
    ciphertext = enc["ciphertext"]

    # Decryption verification
    dec = decryption_details(ciphertext, k1, k2)
    decrypted = dec["plaintext"]

    # Display results
    k1_value.config(text=k1)
    k2_value.config(text=k2)
    cipher_value.config(text=ciphertext)
    decrypted_value.config(text=decrypted)

    # Clear previous details
    details_box.delete("1.0", tk.END)

    # =================================================
    # KEY GENERATION
    # =================================================

    details_box.insert(
        tk.END,
        "S-DES SECURE MESSAGE TOOL\n",
        "main_heading"
    )

    details_box.insert(
        tk.END,
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
    )

    details_box.insert(
        tk.END,
        "KEY GENERATION\n",
        "section"
    )

    details_box.insert(
        tk.END,
        "──────────────────────────────────────────────\n"
    )

    details_box.insert(
        tk.END,
        f"Original Key : {key}\n"
        f"K1           : {k1}\n"
        f"K2           : {k2}\n\n"
    )

    # =================================================
    # ENCRYPTION
    # =================================================

    details_box.insert(
        tk.END,
        "ENCRYPTION\n",
        "section"
    )

    details_box.insert(
        tk.END,
        "──────────────────────────────────────────────\n"
    )

    details_box.insert(
        tk.END,
        f"Plaintext           : {plaintext}\n"
        f"Initial Permutation : {enc['initial_permutation']}\n\n"
    )

    # Round 1
    r1 = enc["round1"]

    details_box.insert(
        tk.END,
        "ROUND 1  [K1]\n",
        "round"
    )

    details_box.insert(
        tk.END,
        f"Left                : {r1['left']}\n"
        f"Right               : {r1['right']}\n"
        f"Expanded Right      : {r1['expanded']}\n"
        f"XOR with K1         : {r1['xor_key']}\n"
        f"S-Box Output        : {r1['sbox_output']}\n"
        f"P4 Output           : {r1['p4']}\n"
        f"Round 1 Result      : {r1['result']}\n\n"
    )

    # Swap
    details_box.insert(
        tk.END,
        "SWAP\n",
        "round"
    )

    details_box.insert(
        tk.END,
        f"After Swap          : {enc['swap']}\n\n"
    )

    # Round 2
    r2 = enc["round2"]

    details_box.insert(
        tk.END,
        "ROUND 2  [K2]\n",
        "round"
    )

    details_box.insert(
        tk.END,
        f"Left                : {r2['left']}\n"
        f"Right               : {r2['right']}\n"
        f"Expanded Right      : {r2['expanded']}\n"
        f"XOR with K2         : {r2['xor_key']}\n"
        f"S-Box Output        : {r2['sbox_output']}\n"
        f"P4 Output           : {r2['p4']}\n"
        f"Round 2 Result      : {r2['result']}\n\n"
    )

    details_box.insert(
        tk.END,
        f"Ciphertext          : {ciphertext}\n\n"
    )

    # =================================================
    # DECRYPTION
    # =================================================

    details_box.insert(
        tk.END,
        "DECRYPTION VERIFICATION\n",
        "section"
    )

    details_box.insert(
        tk.END,
        "──────────────────────────────────────────────\n"
    )

    details_box.insert(
        tk.END,
        f"Ciphertext          : {ciphertext}\n"
        f"Decrypted Plaintext : {decrypted}\n\n"
    )

    if decrypted == plaintext:

        status_value.config(
            text="✓  ENCRYPTION & DECRYPTION SUCCESSFUL",
            fg=SUCCESS
        )

        details_box.insert(
            tk.END,
            "✓ Original plaintext recovered successfully.\n",
            "success"
        )

    else:

        status_value.config(
            text="✗  VERIFICATION FAILED",
            fg=DANGER
        )

        details_box.insert(
            tk.END,
            "✗ Verification failed.\n",
            "error"
        )


# =====================================================
# CLEAR
# =====================================================

def clear_all():

    plaintext_entry.delete(0, tk.END)
    key_entry.delete(0, tk.END)

    k1_value.config(text="---")
    k2_value.config(text="---")
    cipher_value.config(text="---")
    decrypted_value.config(text="---")

    status_value.config(
        text="Ready for encryption",
        fg=MUTED
    )

    details_box.delete("1.0", tk.END)


# =====================================================
# MAIN WINDOW
# =====================================================

root = tk.Tk()

root.title("S-DES Secure Message Tool")
root.geometry("950x850")
root.configure(bg=BG)
root.resizable(False, False)


# =====================================================
# TITLE
# =====================================================

title = tk.Label(
    root,
    text="S-DES SECURE MESSAGE TOOL",
    font=("Arial", 25, "bold"),
    bg=BG,
    fg=TEXT
)

title.pack(pady=(22, 5))


subtitle = tk.Label(
    root,
    text="Simplified Data Encryption Standard  •  Step-by-Step Security Tool",
    font=("Arial", 10),
    bg=BG,
    fg=MUTED
)

subtitle.pack()


# =====================================================
# INPUT CARD
# =====================================================

input_card = tk.Frame(
    root,
    bg=CARD,
    highlightbackground=BORDER,
    highlightthickness=1
)

input_card.pack(
    padx=35,
    pady=20,
    fill="x"
)


input_title = tk.Label(
    input_card,
    text="INPUT DETAILS",
    font=("Arial", 13, "bold"),
    bg=CARD,
    fg=ACCENT
)

input_title.grid(
    row=0,
    column=0,
    columnspan=2,
    sticky="w",
    padx=25,
    pady=(18, 12)
)


# Plaintext label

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


# Plaintext input

plaintext_entry = tk.Entry(
    input_card,
    width=28,
    font=("Consolas", 12, "bold"),
    bg=INPUT_BG,
    fg=TEXT,
    insertbackground=TEXT,
    relief="flat"
)

plaintext_entry.grid(
    row=1,
    column=1,
    padx=25,
    pady=8
)


# Key label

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
    pady=(5, 20)
)


# Key input

key_entry = tk.Entry(
    input_card,
    width=28,
    font=("Consolas", 12, "bold"),
    bg=INPUT_BG,
    fg=TEXT,
    insertbackground=TEXT,
    relief="flat"
)

key_entry.grid(
    row=2,
    column=1,
    padx=25,
    pady=(5, 20)
)


# =====================================================
# BUTTONS
# =====================================================

button_frame = tk.Frame(
    root,
    bg=BG
)

button_frame.pack(pady=5)


encrypt_button = tk.Button(
    button_frame,
    text="🔐  ENCRYPT & VERIFY",
    font=("Arial", 11, "bold"),
    bg=ACCENT,
    fg="white",
    activebackground=ACCENT_DARK,
    activeforeground="white",
    relief="flat",
    padx=25,
    pady=12,
    cursor="hand2",
    command=encrypt_message
)

encrypt_button.grid(
    row=0,
    column=0,
    padx=10
)


clear_button = tk.Button(
    button_frame,
    text="✕  CLEAR",
    font=("Arial", 11, "bold"),
    bg=CARD2,
    fg=TEXT,
    activebackground=BORDER,
    activeforeground=TEXT,
    relief="flat",
    padx=25,
    pady=12,
    cursor="hand2",
    command=clear_all
)

clear_button.grid(
    row=0,
    column=1,
    padx=10
)


# =====================================================
# RESULT CARDS
# =====================================================

result_frame = tk.Frame(
    root,
    bg=BG
)

result_frame.pack(
    padx=35,
    pady=18
)


def create_result_card(parent, title_text, value_text, row, column):

    card = tk.Frame(
        parent,
        bg=CARD,
        width=200,
        height=85,
        highlightbackground=BORDER,
        highlightthickness=1
    )

    card.grid(
        row=row,
        column=column,
        padx=8,
        pady=5
    )

    card.grid_propagate(False)

    tk.Label(
        card,
        text=title_text,
        font=("Arial", 9, "bold"),
        bg=CARD,
        fg=MUTED
    ).pack(pady=(10, 2))

    value = tk.Label(
        card,
        text=value_text,
        font=("Consolas", 13, "bold"),
        bg=CARD,
        fg=TEXT
    )

    value.pack()

    return value


k1_value = create_result_card(
    result_frame,
    "K1",
    "---",
    0,
    0
)

k2_value = create_result_card(
    result_frame,
    "K2",
    "---",
    0,
    1
)

cipher_value = create_result_card(
    result_frame,
    "CIPHERTEXT",
    "---",
    0,
    2
)

decrypted_value = create_result_card(
    result_frame,
    "DECRYPTED",
    "---",
    0,
    3
)


# =====================================================
# STATUS
# =====================================================

status_value = tk.Label(
    root,
    text="Ready for encryption",
    font=("Arial", 12, "bold"),
    bg=BG,
    fg=MUTED
)

status_value.pack(
    pady=(5, 10)
)


# =====================================================
# STEP-BY-STEP TITLE
# =====================================================

details_title = tk.Label(
    root,
    text="STEP-BY-STEP PROCESS",
    font=("Arial", 13, "bold"),
    bg=BG,
    fg=ACCENT
)

details_title.pack(
    pady=(5, 8)
)


# =====================================================
# DETAILS BOX
# =====================================================

details_box = scrolledtext.ScrolledText(
    root,
    width=105,
    height=20,
    font=("Consolas", 10),
    bg="#0B1120",
    fg=TEXT,
    insertbackground=TEXT,
    relief="flat",
    padx=15,
    pady=12
)

details_box.pack(
    padx=35,
    pady=(0, 20)
)


# Text styles

details_box.tag_config(
    "main_heading",
    foreground=ACCENT,
    font=("Consolas", 13, "bold")
)

details_box.tag_config(
    "section",
    foreground="#38BDF8",
    font=("Consolas", 11, "bold")
)

details_box.tag_config(
    "round",
    foreground="#A78BFA",
    font=("Consolas", 10, "bold")
)

details_box.tag_config(
    "success",
    foreground=SUCCESS,
    font=("Consolas", 10, "bold")
)

details_box.tag_config(
    "error",
    foreground=DANGER,
    font=("Consolas", 10, "bold")
)


# =====================================================
# START
# =====================================================

root.mainloop()