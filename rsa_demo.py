from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
import binascii

# Generate RSA key
key = RSA.generate(2048)
public_key = key.publickey()

# Encrypt message
message = b'Post-Quantum Cryptography Demo'
encryptor = PKCS1_OAEP.new(public_key)
encrypted = encryptor.encrypt(message)

print("Encrypted:", binascii.hexlify(encrypted))

# Decrypt message
decryptor = PKCS1_OAEP.new(key)
decrypted = decryptor.decrypt(encrypted)
print("Decrypted:", decrypted.decode())
