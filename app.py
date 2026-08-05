import streamlit as st

# =========================================================
# S-DES SECURE MESSAGE TOOL - WEB APP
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
    return format(sbox[row][col], "02b")


def generate_keys(key):

    p10 = permute(key, P10)

    left = left_shift(p10[:5], 1)
    right = left_shift(p10[5:], 1)

    k1 = permute(left + right, P8)

    left = left_shift(left, 2)
    right = left_shift(right, 2)

    k2 = permute(left + right, P8)

    return k1, k2


def fk(bits, key):

    left = bits[:4]
    right = bits[4:]

    expanded = permute(right, EP)

    xored = xor(expanded, key)

    sbox_output = (
        sbox_lookup(xored[:4], S0)
        + sbox_lookup(xored[4:], S1)
    )

    p4_output = permute(sbox_output, P4)

    new_left = xor(left, p4_output)

    return new_left + right


def encrypt(plaintext, k1, k2):

    initial = permute(plaintext, IP)

    round1 = fk(initial, k1)

    swapped = round1[4:] + round1[:4]

    round2 = fk(swapped, k2)

    ciphertext = permute(round2, IP_INV)

    return ciphertext


def decrypt(ciphertext, k1, k2):

    initial = permute(ciphertext, IP)

    round1 = fk(initial, k2)

    swapped = round1[4:] + round1[:4]

    round2 = fk(swapped, k1)

    plaintext = permute(round2, IP_INV)

    return plaintext


# =========================================================
# PAGE DESIGN
# =========================================================

st.set_page_config(
    page_title="S-DES Secure Message Tool",
    page_icon="🔐",
    layout="centered"
)

st.markdown(
    """
    <style>

    .stApp {
        background-color: #050805;
        color: #F1FFE8;
    }

    h1 {
        color: #7CFC00 !important;
        text-align: center;
    }

    h2, h3 {
        color: #B6FF8A !important;
    }

    .subtitle {
        text-align: center;
        color: #8FA58F;
        font-size: 18px;
        margin-bottom: 30px;
    }

    .result-box {
        background-color: #0B120B;
        border: 1px solid #245C28;
        border-radius: 10px;
        padding: 18px;
        text-align: center;
        margin-top: 10px;
    }

    .result-title {
        color: #8FA58F;
        font-size: 15px;
    }

    .result-value {
        color: #7CFC00;
        font-size: 28px;
        font-weight: bold;
        letter-spacing: 3px;
    }

    </style>
    """,
    unsafe_allow_html=True
)


# =========================================================
# TITLE
# =========================================================

st.title("🔐 S-DES Secure Message Tool")

st.markdown(
    '<div class="subtitle">'
    'Simplified Data Encryption Standard Step-by-Step Security Tool'
    '</div>',
    unsafe_allow_html=True
)


# =========================================================
# INPUT
# =========================================================

st.subheader("📥 Input Details")

plaintext = st.text_input(
    "8-bit Plaintext",
    placeholder="Enter 8-bit binary value"
)

secret_key = st.text_input(
    "10-bit Secret Key",
    placeholder="Enter 10-bit binary value"
)


# =========================================================
# BUTTON
# =========================================================

if st.button("🔐 ENCRYPT & VERIFY", use_container_width=True):

    if len(plaintext) != 8 or any(
        bit not in "01" for bit in plaintext
    ):
        st.error(
            "Invalid Plaintext! Please enter exactly 8 binary bits."
        )

    elif len(secret_key) != 10 or any(
        bit not in "01" for bit in secret_key
    ):
        st.error(
            "Invalid Secret Key! Please enter exactly 10 binary bits."
        )

    else:

        # Generate keys
        k1, k2 = generate_keys(secret_key)

        # Encryption
        ciphertext = encrypt(
            plaintext,
            k1,
            k2
        )

        # Decryption verification
        decrypted = decrypt(
            ciphertext,
            k1,
            k2
        )

        # =================================================
        # KEY RESULTS
        # =================================================

        st.subheader("🔑 Generated Keys")

        col1, col2 = st.columns(2)

        with col1:
            st.markdown(
                f"""
                <div class="result-box">
                    <div class="result-title">K1</div>
                    <div class="result-value">{k1}</div>
                </div>
                """,
                unsafe_allow_html=True
            )

        with col2:
            st.markdown(
                f"""
                <div class="result-box">
                    <div class="result-title">K2</div>
                    <div class="result-value">{k2}</div>
                </div>
                """,
                unsafe_allow_html=True
            )


        # =================================================
        # FINAL RESULT
        # =================================================

        st.subheader("📊 Result")

        col1, col2 = st.columns(2)

        with col1:
            st.markdown(
                f"""
                <div class="result-box">
                    <div class="result-title">CIPHERTEXT</div>
                    <div class="result-value">{ciphertext}</div>
                </div>
                """,
                unsafe_allow_html=True
            )

        with col2:
            st.markdown(
                f"""
                <div class="result-box">
                    <div class="result-title">DECRYPTED</div>
                    <div class="result-value">{decrypted}</div>
                </div>
                """,
                unsafe_allow_html=True
            )


        # =================================================
        # VERIFICATION
        # =================================================

        if decrypted == plaintext:

            st.success(
                "✅ ENCRYPTION & DECRYPTION VERIFIED SUCCESSFULLY!"
            )

        else:

            st.error(
                "❌ Verification Failed."
            )


        # =================================================
        # PROCESS
        # =================================================

        st.subheader("🔐 Encryption & Decryption Process")

        st.write("**1. Key Generation**")
        st.write("10-bit secret key is processed using P10 permutation.")

        st.write("**2. K1 Generation**")
        st.code(k1)

        st.write("**3. K2 Generation**")
        st.code(k2)

        st.write("**4. Initial Permutation**")
        initial = permute(plaintext, IP)
        st.code(initial)

        st.write("**5. Encryption using K1 and K2**")
        st.code(ciphertext)

        st.write("**6. Decryption using K2 and K1**")
        st.code(decrypted)

        st.write("**7. Verification**")

        if decrypted == plaintext:
            st.write(
                "Original Plaintext = Decrypted Plaintext ✅"
            )
        else:
            st.write(
                "Original Plaintext ≠ Decrypted Plaintext ❌"
            )


# =========================================================
# FOOTER
# =========================================================

st.markdown("---")

st.markdown(
    """
    <div style="text-align:center;color:#8FA58F;">
    <b>S-DES Secure Message Tool</b><br>
    Developed using Python & Streamlit<br><br>
    <b>S. Magarasi Keerthana</b><br>
    B.E. Computer Science and Engineering
    </div>
    """,
    unsafe_allow_html=True
)