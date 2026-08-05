# S-DES Key Generation

P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8 = [6, 3, 7, 4, 8, 5, 10, 9]


def permute(bits, table):
    return ''.join(bits[i - 1] for i in table)


def left_shift(bits, count):
    return bits[count:] + bits[:count]


def generate_keys(key):
    # P10 permutation
    p10 = permute(key, P10)

    # Split into two 5-bit halves
    left = p10[:5]
    right = p10[5:]

    # Left shift by 1
    left = left_shift(left, 1)
    right = left_shift(right, 1)

    # Generate K1
    k1 = permute(left + right, P8)

    # Left shift by 2
    left = left_shift(left, 2)
    right = left_shift(right, 2)

    # Generate K2
    k2 = permute(left + right, P8)

    return k1, k2


def key_generation_details(key):
    p10 = permute(key, P10)

    left = p10[:5]
    right = p10[5:]

    # LS-1
    left_shift_1 = left_shift(left, 1)
    right_shift_1 = left_shift(right, 1)

    # K1
    k1 = permute(left_shift_1 + right_shift_1, P8)

    # LS-2
    left_shift_2 = left_shift(left_shift_1, 2)
    right_shift_2 = left_shift(right_shift_1, 2)

    # K2
    k2 = permute(left_shift_2 + right_shift_2, P8)

    return {
        "original_key": key,
        "p10": p10,
        "left_half": left,
        "right_half": right,
        "left_shift_1": left_shift_1,
        "right_shift_1": right_shift_1,
        "k1": k1,
        "left_shift_2": left_shift_2,
        "right_shift_2": right_shift_2,
        "k2": k2
    }