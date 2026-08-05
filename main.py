from sdes import generate_keys, key_generation_details
from encrypt import encrypt, encryption_details
from decrypt import decrypt, decryption_details

print("=" * 55)
print("             S-DES SECURE MESSAGE TOOL")
print("=" * 55)

plaintext = input("\nEnter 8-bit plaintext: ")
key = input("Enter 10-bit key: ")

if len(plaintext) != 8 or any(bit not in "01" for bit in plaintext):
    print("\nError: Plaintext must contain exactly 8 binary bits.")
    exit()

if len(key) != 10 or any(bit not in "01" for bit in key):
    print("\nError: Key must contain exactly 10 binary bits.")
    exit()

# Key Generation
k1, k2 = generate_keys(key)
key_details = key_generation_details(key)

print("\n" + "-" * 55)
print("                 KEY GENERATION")
print("-" * 55)

print("Original Key :", key_details["original_key"])
print("P10          :", key_details["p10"])
print("Left Half    :", key_details["left_half"])
print("Right Half   :", key_details["right_half"])

print("\nAfter Left Shift 1")
print("Left         :", key_details["left_shift_1"])
print("Right        :", key_details["right_shift_1"])
print("K1           :", key_details["k1"])

print("\nAfter Left Shift 2")
print("Left         :", key_details["left_shift_2"])
print("Right        :", key_details["right_shift_2"])
print("K2           :", key_details["k2"])


# Encryption
enc = encryption_details(plaintext, k1, k2)

print("\n" + "-" * 55)
print("             ENCRYPTION DETAILS")
print("-" * 55)

print("Plaintext           :", enc["plaintext"])
print("Initial Permutation :", enc["initial_permutation"])

r1 = enc["round1"]

print("\nROUND 1  [K1]")
print("Left                :", r1["left"])
print("Right               :", r1["right"])
print("Expanded Right      :", r1["expanded"])
print("XOR with K1         :", r1["xor_key"])
print("S-Box Output        :", r1["sbox_output"])
print("P4 Output           :", r1["p4"])
print("Round 1 Result      :", r1["result"])

print("\nSWAP")
print("After Swap          :", enc["swap"])

r2 = enc["round2"]

print("\nROUND 2  [K2]")
print("Left                :", r2["left"])
print("Right               :", r2["right"])
print("Expanded Right      :", r2["expanded"])
print("XOR with K2         :", r2["xor_key"])
print("S-Box Output        :", r2["sbox_output"])
print("P4 Output           :", r2["p4"])
print("Round 2 Result      :", r2["result"])

print("\nAfter Round 2       :", enc["after_round2"])
print("Ciphertext          :", enc["ciphertext"])


# Decryption
ciphertext = enc["ciphertext"]
dec = decryption_details(ciphertext, k1, k2)

print("\n" + "-" * 55)
print("             DECRYPTION DETAILS")
print("-" * 55)

print("Ciphertext          :", dec["ciphertext"])
print("Initial Permutation :", dec["initial_permutation"])

r1 = dec["round1"]

print("\nROUND 1  [K2]")
print("Left                :", r1["left"])
print("Right               :", r1["right"])
print("Expanded Right      :", r1["expanded"])
print("XOR with K2         :", r1["xor_key"])
print("S-Box Output        :", r1["sbox_output"])
print("P4 Output           :", r1["p4"])
print("Round 1 Result      :", r1["result"])

print("\nSWAP")
print("After Swap          :", dec["swap"])

r2 = dec["round2"]

print("\nROUND 2  [K1]")
print("Left                :", r2["left"])
print("Right               :", r2["right"])
print("Expanded Right      :", r2["expanded"])
print("XOR with K1         :", r2["xor_key"])
print("S-Box Output        :", r2["sbox_output"])
print("P4 Output           :", r2["p4"])
print("Round 2 Result      :", r2["result"])

print("\nAfter Round 2       :", dec["after_round2"])
print("Decrypted Plaintext :", dec["plaintext"])


print("\n" + "=" * 55)

if dec["plaintext"] == plaintext:
    print("       ✓ ENCRYPTION & DECRYPTION SUCCESSFUL")
else:
    print("       ✗ VERIFICATION FAILED")

print("=" * 55)