# S-DES Decryption

def xor(a, b):
    return ''.join('1' if x != y else '0' for x, y in zip(a, b))


def sbox_lookup(bits, sbox):
    row = int(bits[0] + bits[3], 2)
    col = int(bits[1] + bits[2], 2)
    return format(sbox[row][col], '02b')


def fk_details(bits, key):
    left = bits[:4]
    right = bits[4:]

    # Expansion / Permutation
    ep = [4, 1, 2, 3, 2, 3, 4, 1]
    expanded = ''.join(right[i - 1] for i in ep)

    # XOR with key
    temp = xor(expanded, key)

    # S-Boxes
    s0 = [
        [1, 0, 3, 2],
        [3, 2, 1, 0],
        [0, 2, 1, 3],
        [3, 1, 3, 2]
    ]

    s1 = [
        [0, 1, 2, 3],
        [2, 0, 1, 3],
        [3, 0, 1, 0],
        [2, 1, 0, 3]
    ]

    left_sbox = sbox_lookup(temp[:4], s0)
    right_sbox = sbox_lookup(temp[4:], s1)

    sbox_output = left_sbox + right_sbox

    # P4
    p4 = [2, 4, 3, 1]
    p4_result = ''.join(sbox_output[i - 1] for i in p4)

    new_left = xor(left, p4_result)

    result = new_left + right

    return result, {
        "left": left,
        "right": right,
        "expanded": expanded,
        "xor_key": temp,
        "sbox_output": sbox_output,
        "p4": p4_result,
        "result": result
    }


def fk(bits, key):
    result, details = fk_details(bits, key)
    return result


def decrypt(ciphertext, k1, k2):

    # Initial Permutation
    ip = [2, 6, 3, 1, 4, 8, 5, 7]
    bits = ''.join(ciphertext[i - 1] for i in ip)

    # Decryption uses K2 first
    bits = fk(bits, k2)

    # Swap halves
    bits = bits[4:] + bits[:4]

    # Then K1
    bits = fk(bits, k1)

    # Inverse IP
    ip_inv = [4, 1, 3, 5, 7, 2, 8, 6]
    plaintext = ''.join(bits[i - 1] for i in ip_inv)

    return plaintext


def decryption_details(ciphertext, k1, k2):

    # Initial Permutation
    ip = [2, 6, 3, 1, 4, 8, 5, 7]

    initial_permutation = ''.join(
        ciphertext[i - 1] for i in ip
    )

    # Round 1 - K2
    after_round1, round1 = fk_details(
        initial_permutation, k2
    )

    # Swap
    swapped = after_round1[4:] + after_round1[:4]

    # Round 2 - K1
    after_round2, round2 = fk_details(
        swapped, k1
    )

    # Inverse IP
    ip_inv = [4, 1, 3, 5, 7, 2, 8, 6]

    plaintext = ''.join(
        after_round2[i - 1] for i in ip_inv
    )

    return {
        "ciphertext": ciphertext,
        "initial_permutation": initial_permutation,
        "round1": round1,
        "after_round1": after_round1,
        "swap": swapped,
        "round2": round2,
        "after_round2": after_round2,
        "plaintext": plaintext
    }