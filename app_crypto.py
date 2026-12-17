import io
import math
import hashlib
import secrets
import base64

import numpy as np
import streamlit as st
from PIL import Image

# Cryptographic primitives: pip install pycryptodome cryptography
from Crypto.Cipher import AES, DES, DES3, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization


# ============================================================
# Helpers
# ============================================================
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def clean_text(text):
    return "".join(ch for ch in text.upper() if ch in ALPHABET)


def mod_inverse(a, n):
    a %= n
    if math.gcd(a, n) != 1:
        raise ValueError(f"L'inverse modulaire n'existe pas car PGCD({a}, {n}) != 1.")
    return pow(a, -1, n)


def egcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def caesar_encrypt(text, k):
    return "".join(ALPHABET[(ALPHABET.index(c) + k) % 26] if c in ALPHABET else c
                   for c in text.upper())


def caesar_decrypt(text, k):
    return caesar_encrypt(text, -k)


def affine_encrypt(text, a, b):
    mod_inverse(a, 26)
    return "".join(ALPHABET[(a * ALPHABET.index(c) + b) % 26] if c in ALPHABET else c
                   for c in text.upper())


def affine_decrypt(text, a, b):
    inv = mod_inverse(a, 26)
    return "".join(ALPHABET[(inv * (ALPHABET.index(c) - b)) % 26] if c in ALPHABET else c
                   for c in text.upper())


def vigenere(text, key, decrypt=False):
    key = clean_text(key)
    if not key:
        raise ValueError("La clé Vigenère doit contenir au moins une lettre.")
    out, j = [], 0
    for ch in text.upper():
        if ch in ALPHABET:
            p = ALPHABET.index(ch)
            k = ALPHABET.index(key[j % len(key)])
            out.append(ALPHABET[(p - k if decrypt else p + k) % 26])
            j += 1
        else:
            out.append(ch)
    return "".join(out)


def hill_transform(text, matrix, decrypt=False):
    a, b = matrix[0]
    c, d = matrix[1]
    det = (a * d - b * c) % 26
    invdet = mod_inverse(det, 26)
    inv_matrix = [[(d * invdet) % 26, (-b * invdet) % 26],
                  [(-c * invdet) % 26, (a * invdet) % 26]]
    mat = inv_matrix if decrypt else [[a % 26, b % 26], [c % 26, d % 26]]
    raw = clean_text(text)
    if len(raw) % 2:
        raw += "X"
    result = []
    for i in range(0, len(raw), 2):
        x, y = ALPHABET.index(raw[i]), ALPHABET.index(raw[i + 1])
        result.append(ALPHABET[(mat[0][0] * x + mat[0][1] * y) % 26])
        result.append(ALPHABET[(mat[1][0] * x + mat[1][1] * y) % 26])
    return "".join(result)


def aes_encrypt(data, key_bits=256):
    key = secrets.token_bytes(key_bits // 8)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return key, cipher.nonce, tag, ciphertext


def aes_decrypt(key, nonce, tag, ciphertext):
    return AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ciphertext, tag)


def des3_encrypt(data, algorithm="AES"):
    if algorithm == "DES":
        key = secrets.token_bytes(8)
        cipher = DES.new(key, DES.MODE_CBC)
        return key, cipher.iv, pad(data, 8), cipher.encrypt(pad(data, 8))
    if algorithm == "3DES":
        while True:
            try:
                key = DES3.adjust_key_parity(secrets.token_bytes(24))
                break
            except ValueError:
                continue
        cipher = DES3.new(key, DES3.MODE_CBC)
        padded = pad(data, 8)
        return key, cipher.iv, padded, cipher.encrypt(padded)
    raise ValueError("Algorithme inconnu")


def des3_decrypt(data, key, iv, algorithm):
    cipher_cls = DES if algorithm == "DES" else DES3
    return unpad(cipher_cls.new(key, cipher_cls.MODE_CBC, iv=iv).decrypt(data), 8)


def rsa_generate():
    key = RSA.generate(2048)
    return key.export_key(), key.publickey().export_key()


def rsa_encrypt(data, public_pem):
    public_key = RSA.import_key(public_pem)
    # RSA-OAEP accepts only short messages; use hybrid encryption for larger data.
    session_key = secrets.token_bytes(32)
    wrapped_key = PKCS1_OAEP.new(public_key).encrypt(session_key)
    cipher = AES.new(session_key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return wrapped_key, cipher.nonce, tag, ciphertext


def rsa_decrypt(payload, private_pem):
    wrapped_key, nonce, tag, ciphertext = payload
    private_key = RSA.import_key(private_pem)
    session_key = PKCS1_OAEP.new(private_key).decrypt(wrapped_key)
    return AES.new(session_key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ciphertext, tag)


def ecc_encrypt(data, recipient_public_pem):
    recipient_public = serialization.load_pem_public_key(recipient_public_pem)
    ephemeral_private = ec.generate_private_key(ec.SECP256R1())
    shared = ephemeral_private.exchange(ec.ECDH(), recipient_public)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=b"crypto-course-ecc-hybrid").derive(shared)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, data, None)
    ephemeral_public = ephemeral_private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return ephemeral_public, nonce, ciphertext


def ecc_decrypt(payload, recipient_private_pem):
    ephemeral_public_pem, nonce, ciphertext = payload
    private_key = serialization.load_pem_private_key(recipient_private_pem, password=None)
    ephemeral_public = serialization.load_pem_public_key(ephemeral_public_pem)
    shared = private_key.exchange(ec.ECDH(), ephemeral_public)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=b"crypto-course-ecc-hybrid").derive(shared)
    return AESGCM(key).decrypt(nonce, ciphertext, None)


def elgamal_parameters():
    # Small educational parameters only. Never use these values for real security.
    p = 467
    g = 2
    x = secrets.randbelow(p - 2) + 1
    y = pow(g, x, p)
    return p, g, x, y


def elgamal_encrypt_number(m, p, g, y):
    if not 0 <= m < p:
        raise ValueError(f"Pour cet exemple pédagogique, le nombre doit être entre 0 et {p-1}.")
    k = secrets.randbelow(p - 2) + 1
    return pow(g, k, p), (m * pow(y, k, p)) % p


def elgamal_decrypt_number(pair, p, x):
    a, b = pair
    shared = pow(a, x, p)
    return (b * mod_inverse(shared, p)) % p


def tent_map(x0, r, length):
    seq = np.empty(length, dtype=np.float64)
    seq[0] = x0
    for i in range(1, length):
        seq[i] = r * seq[i-1] if seq[i-1] < 0.5 else r * (1 - seq[i-1])
    return seq


def tent_image_encrypt(rgb, x0, r):
    h, w, _ = rgb.shape
    n = h * w
    if n < 256:
        raise ValueError("L'image doit contenir au moins 256 pixels.")
    u = tent_map(x0, r, 2*n)
    k = (np.floor(u[:n] * 1e8) % 256).astype(np.uint8)
    l = (np.floor(u[n:] * 1e8) % 256).astype(np.uint8)
    c = (k % 2).astype(np.uint8)
    s1 = np.argsort(k[:256]).astype(np.uint8).reshape(16, 16)
    s2 = np.argsort(l[:256]).astype(np.uint8).reshape(16, 16)
    channels = [rgb[:, :, i].flatten().copy() for i in range(3)]
    xor_rgb = np.bitwise_xor(np.bitwise_xor(channels[0][1:], channels[1][1:]), channels[2][1:])
    iv = np.uint8(np.sum(xor_rgb) % 256)
    out = []
    for v in channels:
        v[0] ^= iv
        vc = np.zeros(n, dtype=np.uint8)
        vc[0] = v[0]
        for i in range(1, n):
            temp = int(v[i] ^ vc[i-1])
            box = s1 if c[i] == 0 else s2
            vc[i] = box[temp >> 4, temp & 15] ^ k[i]
        out.append(vc.reshape(h, w))
    return np.stack(out, axis=-1), (float(x0), float(r), int(iv))


def tent_image_decrypt(encrypted, x0, r):
    h, w, _ = encrypted.shape
    n = h*w
    u = tent_map(x0, r, 2*n)
    k = (np.floor(u[:n] * 1e8) % 256).astype(np.uint8)
    l = (np.floor(u[n:] * 1e8) % 256).astype(np.uint8)
    c = (k % 2).astype(np.uint8)
    s1 = np.argsort(k[:256]).astype(np.uint8).reshape(16, 16)
    s2 = np.argsort(l[:256]).astype(np.uint8).reshape(16, 16)
    inv_boxes = []
    for box in (s1, s2):
        inv = np.zeros(256, dtype=np.uint8)
        for rr in range(16):
            for cc in range(16):
                inv[int(box[rr, cc])] = (rr << 4) | cc
        inv_boxes.append(inv)
    channels = [encrypted[:, :, i].flatten() for i in range(3)]
    plain = []
    for vc in channels:
        v = np.zeros(n, dtype=np.uint8)
        v[0] = vc[0]
        for i in range(n-1, 0, -1):
            s = int(vc[i] ^ k[i])
            inv = inv_boxes[0] if c[i] == 0 else inv_boxes[1]
            v[i] = inv[s] ^ vc[i-1]
        plain.append(v)
    xor_rgb = np.bitwise_xor(np.bitwise_xor(plain[0][1:], plain[1][1:]), plain[2][1:])
    iv = np.uint8(np.sum(xor_rgb) % 256)
    for v in plain:
        v[0] ^= iv
    return np.stack([v.reshape(h, w) for v in plain], axis=-1)


def image_entropy(channel):
    counts = np.bincount(channel.ravel(), minlength=256)
    probs = counts[counts > 0] / channel.size
    return float(-np.sum(probs * np.log2(probs)))


def image_bytes(rgb):
    buf = io.BytesIO()
    Image.fromarray(rgb.astype(np.uint8), "RGB").save(buf, format="PNG")
    return buf.getvalue()


# ============================================================
# Streamlit interface
# ============================================================
st.set_page_config(page_title="Plateforme de cryptographie", page_icon="🔐", layout="wide")
st.markdown("""
<style>
.stApp {background:#f5f7fb}
h1,h2,h3 {color:#164b78}
.block-container {padding-top:2rem}
div[data-testid="stMetric"] {background:white;padding:12px;border-radius:10px}
</style>
""", unsafe_allow_html=True)

st.title("🔐 Plateforme interactive de cryptographie")
st.caption("Cours, formules, démonstrations et applications pratiques")
section = st.sidebar.radio("Navigation", [
    "Accueil", "Chiffrement symétrique", "Chiffrement asymétrique",
    "Chiffrement d'images", "Arithmétique cryptographique", "Hachage"
])

if section == "Accueil":
    st.subheader("Bienvenue")
    st.write("Cette plateforme regroupe les notions du cours : cryptographie classique, moderne, chiffrement d'images, arithmétique modulaire et fonctions de hachage.")
    c1,c2,c3 = st.columns(3)
    c1.metric("Familles", "3")
    c2.metric("Algorithmes texte", "7+")
    c3.metric("Modules", "6")
    st.info("Choisissez une rubrique dans le menu à gauche. Chaque démonstration affiche la formule mathématique correspondante.")
    st.markdown("**Important :** les chiffrements classiques et les petits exemples RSA/ElGamal sont pédagogiques. Pour protéger de vraies données, privilégiez AES-GCM et des bibliothèques cryptographiques reconnues.")

elif section == "Chiffrement symétrique":
    st.header("1. Chiffrement symétrique")
    st.latex(r"C=E_K(M) \qquad M=D_K(C)")
    st.write("Une même clé secrète sert au chiffrement et au déchiffrement.")
    method = st.selectbox("Choisir un algorithme", ["César", "Affine", "Vigenère", "Hill 2×2", "AES-128/192/256-GCM", "DES (démo historique)", "3DES (démo historique)"])
    action = st.radio("Opération", ["Chiffrer", "Déchiffrer"], horizontal=True)
    text_input = st.text_area("Texte / message", "BONJOUR")
    if method == "César":
        k = st.number_input("Clé k", 0, 25, 3)
        st.latex(r"C=(P+k)\bmod 26")
        st.latex(r"P=(C-k)\bmod 26")
        result = caesar_encrypt(text_input, int(k)) if action == "Chiffrer" else caesar_decrypt(text_input, int(k))
        st.code(result)
    elif method == "Affine":
        a = st.number_input("Clé a (PGCD(a,26)=1)", value=5)
        b = st.number_input("Clé b", value=8)
        st.latex(r"C=(aP+b)\bmod26")
        st.latex(r"P=a^{-1}(C-b)\bmod26")
        if st.button("Exécuter"):
            try:
                result = affine_encrypt(text_input, int(a), int(b)) if action == "Chiffrer" else affine_decrypt(text_input, int(a), int(b))
                st.success(result)
                st.write(f"Inverse modulaire de a : {mod_inverse(int(a),26)}")
            except Exception as e: st.error(str(e))
    elif method == "Vigenère":
        key = st.text_input("Mot-clé", "CLE")
        st.latex(r"C_i=(P_i+K_i)\bmod26")
        st.latex(r"P_i=(C_i-K_i)\bmod26")
        if st.button("Exécuter"):
            try: st.success(vigenere(text_input, key, action=="Déchiffrer"))
            except Exception as e: st.error(str(e))
    elif method == "Hill 2×2":
        a=st.number_input("a", value=3); b=st.number_input("b", value=3)
        c=st.number_input("c", value=2); d=st.number_input("d", value=5)
        st.latex(r"C=K P\bmod26 \qquad P=K^{-1}C\bmod26")
        st.latex(r"\gcd(\det(K),26)=1")
        if st.button("Exécuter"):
            try: st.success(hill_transform(text_input, [[int(a),int(b)],[int(c),int(d)]], action=="Déchiffrer"))
            except Exception as e: st.error(str(e))
    else:
        data = text_input.encode("utf-8")
        if method.startswith("AES"):
            bits = int(method.split("-")[1].split("/")[0]) if "/" not in method else int(method.split("-")[1].split("/")[0])
            st.latex(r"C=\operatorname{AES\mbox{-}GCM}_K(M)")
            st.caption("AES-GCM fournit chiffrement et authentification. La démonstration génère une clé aléatoire à chaque chiffrement.")
            if action == "Chiffrer":
                if st.button("Chiffrer avec AES-GCM"):
                    key, nonce, tag, ct = aes_encrypt(data, bits)
                    st.session_state["aes_payload"]=(key,nonce,tag,ct)
                    st.code(base64.b64encode(nonce+tag+ct).decode())
                    st.code("Clé (à conserver secrètement) : "+base64.b64encode(key).decode())
            else:
                st.info("Pour déchiffrer, utilisez la clé et les données produites lors du chiffrement dans la même session.")
                key_b64=st.text_input("Clé Base64")
                payload_b64=st.text_area("Données Base64 (nonce + tag + ciphertext)")
                if st.button("Déchiffrer AES-GCM"):
                    try:
                        raw=base64.b64decode(payload_b64); key=base64.b64decode(key_b64)
                        plain=aes_decrypt(key,raw[:16],raw[16:32],raw[32:])
                        st.success(plain.decode("utf-8"))
                    except Exception as e: st.error(f"Échec du déchiffrement : {e}")
        else:
            st.latex(r"C=E_K(M),\quad M=D_K(C)")
            st.warning("DES et 3DES sont obsolètes et affichés uniquement pour l'étude du cours.")
            if action == "Chiffrer":
                if st.button("Chiffrer"):
                    try:
                        key,iv,padded,ct=des3_encrypt(data,method.split()[0])
                        st.session_state["legacy_payload"]=(key,iv,method.split()[0])
                        st.code("Ciphertext (Base64): "+base64.b64encode(iv+ct).decode())
                        st.code("Clé (Base64): "+base64.b64encode(key).decode())
                    except Exception as e: st.error(str(e))
            else:
                key_b64=st.text_input("Clé Base64")
                blob_b64=st.text_area("IV + ciphertext en Base64")
                if st.button("Déchiffrer"):
                    try:
                        raw=base64.b64decode(blob_b64); key=base64.b64decode(key_b64)
                        st.success(des3_decrypt(raw[8:],key,raw[:8],method.split()[0]).decode("utf-8"))
                    except Exception as e: st.error(str(e))

elif section == "Chiffrement asymétrique":
    st.header("2. Chiffrement asymétrique")
    st.latex(r"C=E_{K_{pub}}(M)\qquad M=D_{K_{priv}}(C)")
    st.write("La clé publique chiffre ou participe à l'établissement de clé ; la clé privée permet le déchiffrement.")
    method=st.selectbox("Algorithme",["RSA (hybride OAEP + AES-GCM)","ECC (ECDH + AES-GCM)","ElGamal (exemple numérique)"])
    if method.startswith("RSA"):
        st.latex(r"n=pq,\quad \varphi(n)=(p-1)(q-1)")
        st.latex(r"ed\equiv1\pmod{\varphi(n)}")
        st.latex(r"C=M^e\bmod n,\quad M=C^d\bmod n")
        st.caption("Pour les fichiers et longs messages, RSA ne chiffre pas directement tout le contenu : RSA-OAEP protège une clé AES, puis AES-GCM chiffre les données.")
        if st.button("Générer une paire RSA 2048 bits"):
            priv,pub=rsa_generate()
            st.session_state["rsa_priv"]=priv
            st.session_state["rsa_pub"]=pub
        if "rsa_pub" in st.session_state:
            st.download_button("Télécharger clé publique PEM",st.session_state["rsa_pub"],"rsa_public.pem")
            st.download_button("Télécharger clé privée PEM",st.session_state["rsa_priv"],"rsa_private.pem")
        operation=st.radio("Opération RSA",["Chiffrer","Déchiffrer"],horizontal=True)
        msg=st.text_area("Message RSA","Message à protéger")
        if operation=="Chiffrer":
            pub_file=st.file_uploader("Clé publique PEM",type=["pem"],key="rsapub")
            if st.button("Chiffrer RSA") and pub_file:
                try:
                    payload=rsa_encrypt(msg.encode(),pub_file.read())
                    packed=b"CRSA1"+len(payload[0]).to_bytes(2,"big")+payload[0]+payload[1]+payload[2]+payload[3]
                    st.download_button("Télécharger le paquet chiffré",packed,"message_rsa_hybride.bin")
                    st.code(base64.b64encode(packed).decode())
                except Exception as e: st.error(str(e))
        else:
            priv_file=st.file_uploader("Clé privée PEM",type=["pem"],key="rsapriv")
            blob=st.file_uploader("Paquet chiffré .bin",key="rsablob")
            if st.button("Déchiffrer RSA") and priv_file and blob:
                try:
                    raw=blob.read(); size=int.from_bytes(raw[5:7],"big")
                    wrapped=raw[7:7+size]; nonce=raw[7+size:23+size]; tag=raw[23+size:39+size]; ct=raw[39+size:]
                    st.success(rsa_decrypt((wrapped,nonce,tag,ct),priv_file.read()).decode())
                except Exception as e: st.error(str(e))
    elif method.startswith("ECC"):
        st.latex(r"S=ECDH(sk_{priv},pk_{ephemeral})")
        st.latex(r"K=HKDF(S),\quad C=AES\mbox{-}GCM_K(M)")
        st.caption("ECC utilise ici ECDH pour établir une clé partagée, puis AES-GCM pour chiffrer le message (schéma hybride).")
        if st.button("Générer une paire ECC"):
            private=ec.generate_private_key(ec.SECP256R1())
            st.session_state["ecc_priv"]=private.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
            st.session_state["ecc_pub"]=private.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        if "ecc_pub" in st.session_state:
            st.download_button("Clé publique ECC",st.session_state["ecc_pub"],"ecc_public.pem")
            st.download_button("Clé privée ECC",st.session_state["ecc_priv"],"ecc_private.pem")
        op=st.radio("Opération ECC",["Chiffrer","Déchiffrer"],horizontal=True)
        if op=="Chiffrer":
            pub=st.file_uploader("Clé publique ECC PEM",type=["pem"],key="eccpub")
            msg=st.text_area("Message ECC","Bonjour")
            if st.button("Chiffrer ECC") and pub:
                try:
                    ep,nonce,ct=ecc_encrypt(msg.encode(),pub.read())
                    pack=len(ep).to_bytes(4,"big")+ep+nonce+ct
                    st.download_button("Télécharger paquet ECC",pack,"ecc_message.bin")
                except Exception as e: st.error(str(e))
        else:
            priv=st.file_uploader("Clé privée ECC PEM",type=["pem"],key="eccpriv")
            blob=st.file_uploader("Paquet ECC",key="eccblob")
            if st.button("Déchiffrer ECC") and priv and blob:
                try:
                    raw=blob.read(); size=int.from_bytes(raw[:4],"big")
                    st.success(ecc_decrypt((raw[4:4+size],raw[4+size:16+size],raw[16+size:]),priv.read()).decode())
                except Exception as e: st.error(str(e))
    else:
        st.warning("ElGamal ci-dessous est une démonstration sur petits nombres, pas un chiffrement de production.")
        p,g,x,y=elgamal_parameters()
        st.write(f"Paramètres de démonstration : p={p}, g={g}, clé privée x={x}, clé publique y={y}")
        st.latex(r"y=g^x\bmod p")
        st.latex(r"(c_1,c_2)=(g^k,\;m y^k)\bmod p")
        st.latex(r"m=c_2(c_1^x)^{-1}\bmod p")
        m=st.number_input("Nombre m à chiffrer (0 à 466)",0,466,123)
        if st.button("Exécuter ElGamal"):
            pair=elgamal_encrypt_number(int(m),p,g,y)
            decoded=elgamal_decrypt_number(pair,p,x)
            st.write("Chiffrement (c1, c2) :",pair)
            st.success(f"Déchiffrement : {decoded}")

elif section == "Chiffrement d'images":
    st.header("3. Chiffrement d'images")
    st.write("Importer une image, choisir la méthode, puis afficher la formule et les étapes utilisées.")
    uploaded=st.file_uploader("Importer une image",type=["png","jpg","jpeg","bmp","tif","tiff"])
    method=st.selectbox("Méthode de chiffrement",["AES-256-GCM (recommandé)","Carte chaotique Tente (méthode du mini-projet)","RSA hybride (RSA-OAEP + AES-GCM)"])
    if uploaded:
        img=Image.open(uploaded).convert("RGB")
        arr=np.asarray(img,dtype=np.uint8)
        st.image(img,caption=f"Image originale — {img.width} × {img.height}",width=450)
        if method.startswith("AES"):
            st.latex(r"C=\operatorname{AES\mbox{-}GCM}_K(M)")
            st.markdown("**Étapes :** sérialisation des octets de l'image → génération d'une clé AES-256 et d'un nonce → chiffrement authentifié → stockage du nonce, tag et ciphertext.")
            if st.button("Chiffrer l'image avec AES-256-GCM"):
                key,nonce,tag,ct=aes_encrypt(image_bytes(arr),256)
                package=b"IMGA1"+nonce+tag+ct
                st.session_state["img_aes_key"]=key
                st.success("Image chiffrée. Le résultat est un fichier binaire, pas une image PNG affichable.")
                st.code("Clé AES (Base64) : "+base64.b64encode(key).decode())
                st.download_button("Télécharger l'image chiffrée",package,"image_aes_chiffree.bin")
        elif method.startswith("Carte"):
            x0=st.number_input("x₀",min_value=0.000001,max_value=0.499999,value=0.234567,format="%.6f")
            r=st.number_input("r",min_value=1.000001,max_value=1.999999,value=1.999999,format="%.6f")
            st.latex(r"x_{n+1}= \begin{cases}rx_n & x_n<0.5\\r(1-x_n)&x_n\geq0.5\end{cases}")
            st.latex(r"K_i=\lfloor 10^8u_i\rfloor\bmod256")
            st.latex(r"T_i=S_{C_i}(P_i\oplus C_{i-1})\oplus K_i")
            st.latex(r"P_i=S^{-1}_{C_i}(T_i\oplus K_i)\oplus T_{i-1}")
            st.markdown("**Étapes :** génération de la séquence Tente → génération de K et des S-Boxes → calcul de IV → substitution et XOR avec chaînage sur les canaux RGB.")
            if st.button("Chiffrer l'image avec Tente"):
                try:
                    encrypted,params=tent_image_encrypt(arr,float(x0),float(r))
                    decrypted=tent_image_decrypt(encrypted,float(x0),float(r))
                    c1,c2,c3=st.columns(3)
                    c1.image(arr,caption="Originale")
                    c2.image(encrypted,caption="Chiffrée")
                    c3.image(decrypted,caption="Déchiffrée")
                    st.success("Déchiffrement identique : "+str(np.array_equal(arr,decrypted)))
                    st.write("Paramètres à conserver :",params)
                    st.download_button("Télécharger l'image chiffrée (PNG)",image_bytes(encrypted),"image_tente_chiffree.png")
                    st.download_button("Télécharger l'image déchiffrée",image_bytes(decrypted),"image_tente_dechiffree.png")
                    st.write("Entropie moyenne originale :",round(np.mean([image_entropy(arr[:,:,i]) for i in range(3)]),4))
                    st.write("Entropie moyenne chiffrée :",round(np.mean([image_entropy(encrypted[:,:,i]) for i in range(3)]),4))
                except Exception as e: st.error(str(e))
        else:
            st.latex(r"K_s\leftarrow \text{random};\quad C_s=AES\mbox{-}GCM_{K_s}(Image)")
            st.latex(r"C_K=RSA\mbox{-}OAEP_{K_{pub}}(K_s)")
            st.markdown("**Principe hybride :** RSA chiffre une petite clé AES ; AES-GCM chiffre les octets de l'image. RSA ne chiffre pas directement tous les pixels.")
            pub=st.file_uploader("Clé publique RSA PEM",type=["pem"],key="imgpub")
            if st.button("Chiffrer image avec RSA hybride") and pub:
                try:
                    wrapped,nonce,tag,ct=rsa_encrypt(image_bytes(arr),pub.read())
                    package=b"IRSA1"+len(wrapped).to_bytes(2,"big")+wrapped+nonce+tag+ct
                    st.download_button("Télécharger image chiffrée",package,"image_rsa_hybride.bin")
                except Exception as e: st.error(str(e))
    st.info("Pour les méthodes AES et RSA hybride, le résultat chiffré est un fichier .bin : des données chiffrées ne constituent généralement plus une image PNG valide.")

elif section == "Arithmétique cryptographique":
    st.header("4. Arithmétique pour la cryptographie")
    topic=st.selectbox("Outil",["Division euclidienne et modulo","PGCD / Euclide / Bézout","Inverse modulaire","Exponentiation modulaire","Inverse matrice 2×2 modulo 26"])
    if topic=="Division euclidienne et modulo":
        a=st.number_input("a",value=247); b=st.number_input("b",min_value=1,value=17)
        if st.button("Calculer"):
            q,r=divmod(int(a),int(b))
            st.latex(r"a=bq+r")
            st.success(f"{a} = {b} × {q} + {r} ; donc {a} mod {b} = {r}")
    elif topic=="PGCD / Euclide / Bézout":
        a=st.number_input("a",value=252); b=st.number_input("b",value=198)
        if st.button("Calculer PGCD"):
            g,x,y=egcd(int(a),int(b))
            st.latex(r"au+bv=\gcd(a,b)")
            st.success(f"PGCD = {g} ; Bézout : {a}×({x}) + {b}×({y}) = {g}")
    elif topic=="Inverse modulaire":
        a=st.number_input("a",value=3); n=st.number_input("modulo n",min_value=2,value=7)
        if st.button("Trouver l'inverse"):
            try:
                inv=mod_inverse(int(a),int(n))
                st.latex(r"ab\equiv1\pmod n")
                st.success(f"{a}⁻¹ mod {n} = {inv}")
            except Exception as e: st.error(str(e))
    elif topic=="Exponentiation modulaire":
        a=st.number_input("Base a",value=3); k=st.number_input("Exposant k",value=13); n=st.number_input("Modulo n",min_value=2,value=17)
        if st.button("Calculer puissance modulaire"):
            st.latex(r"a^k\bmod n")
            st.success(f"{a}^{k} mod {n} = {pow(int(a),int(k),int(n))}")
    else:
        a=st.number_input("a",value=3); b=st.number_input("b",value=3); c=st.number_input("c",value=2); d=st.number_input("d",value=5)
        det=(int(a)*int(d)-int(b)*int(c))%26
        st.latex(r"A^{-1}=(\det A)^{-1}\begin{pmatrix}d&-b\\-c&a\end{pmatrix}\pmod{26}")
        if st.button("Calculer inverse"):
            try:
                invdet=mod_inverse(det,26)
                matrix=[[(int(d)*invdet)%26,(-int(b)*invdet)%26],
                        [(-int(c)*invdet)%26,(int(a)*invdet)%26]]
                st.success(f"Déterminant modulo 26 : {det}")
                st.write("Matrice inverse modulo 26 :",matrix)
            except Exception as e: st.error(str(e))

else:
    st.header("5. Fonctions de hachage")
    st.latex(r"h=H(M)")
    st.write("Le hachage produit une empreinte de taille fixe. Il ne s'agit pas d'un chiffrement : on ne peut pas déchiffrer une empreinte.")
    msg=st.text_area("Message à hacher","Bonjour")
    algorithm=st.selectbox("Fonction",["MD5 (non sécurisé)","SHA-256","SHA-512"])
    if st.button("Calculer l'empreinte"):
        data=msg.encode("utf-8")
        if algorithm.startswith("MD5"):
            digest=hashlib.md5(data).hexdigest()
            st.warning("MD5 est vulnérable aux collisions ; ne pas l'utiliser pour la sécurité.")
        elif algorithm=="SHA-256": digest=hashlib.sha256(data).hexdigest()
        else: digest=hashlib.sha512(data).hexdigest()
        st.code(digest)
        st.write(f"Longueur : {len(digest)*4} bits")
