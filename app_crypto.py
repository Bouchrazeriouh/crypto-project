
import streamlit as st
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import plotly.express as px
import plotly.graph_objects as go
from PIL import Image
import io, math, hashlib, secrets, base64

from Crypto.Cipher import AES, DES, DES3, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ============================================================
# CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="CRPgraphie | Cryptography Lab",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ============================================================
# DESIGN CSS
# ============================================================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

.stApp {
    background: #F4F7FC;
    color: #172B4D;
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #101D35 0%, #172B4D 100%);
}

[data-testid="stSidebar"] * {
    color: #EAF0FA !important;
}

[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {
    color: #B9C8DF !important;
}

.block-container {
    padding-top: 1.8rem;
    padding-bottom: 3rem;
    max-width: 1450px;
}

h1, h2, h3 {
    color: #172B4D;
    font-weight: 800;
}

p {
    color: #52647D;
}

.logo-box {
    display: flex;
    align-items: center;
    gap: 13px;
    padding: 15px 10px 24px 10px;
    border-bottom: 1px solid rgba(255,255,255,.15);
    margin-bottom: 22px;
}

.logo-symbol {
    width: 48px;
    height: 48px;
    border-radius: 15px;
    background: linear-gradient(135deg, #19B7A5, #3679D9);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 25px;
    box-shadow: 0 5px 20px rgba(25,183,165,.25);
}

.logo-title {
    color: white;
    font-size: 22px;
    font-weight: 800;
    letter-spacing: .5px;
}

.logo-sub {
    color: #AFC0D9;
    font-size: 10px;
    letter-spacing: 2px;
}

.hero {
    background: linear-gradient(120deg, #142B4D, #245B86);
    border-radius: 22px;
    padding: 32px;
    color: white;
    margin-bottom: 25px;
    box-shadow: 0 12px 30px rgba(20,43,77,.12);
}

.hero h1 {
    color: white;
    font-size: 34px;
    margin-bottom: 8px;
}

.hero p {
    color: #D8E6F5;
    font-size: 15px;
}

.hero-tag {
    display: inline-block;
    background: rgba(25,183,165,.18);
    color: #72E6D7;
    border: 1px solid rgba(25,183,165,.4);
    padding: 6px 13px;
    border-radius: 20px;
    font-size: 12px;
    font-weight: 700;
    margin-bottom: 12px;
}

.metric-card {
    background: white;
    border: 1px solid #E6ECF4;
    border-radius: 16px;
    padding: 20px;
    box-shadow: 0 4px 15px rgba(25,45,75,.04);
}

.metric-label {
    color: #75849A;
    font-size: 12px;
    font-weight: 600;
}

.metric-value {
    color: #172B4D;
    font-size: 29px;
    font-weight: 800;
    margin-top: 7px;
}

.metric-icon {
    font-size: 23px;
}

.info-card {
    background: white;
    border: 1px solid #E6ECF4;
    border-radius: 16px;
    padding: 22px;
    margin-bottom: 14px;
}

.info-card h3 {
    font-size: 17px;
}

.formula-card {
    background: #EAF3FC;
    border-left: 4px solid #19A99B;
    padding: 15px 20px;
    border-radius: 9px;
    margin: 15px 0;
}

div.stButton > button {
    background: linear-gradient(100deg, #167D91, #2367A8);
    color: white;
    border: none;
    border-radius: 10px;
    padding: 10px 22px;
    font-weight: 700;
    transition: .2s;
}

div.stButton > button:hover {
    background: linear-gradient(100deg, #126C7D, #174F88);
    color: white;
    transform: translateY(-2px);
}

.stDownloadButton button {
    border-radius: 9px;
}

[data-testid="stMetric"] {
    background: white;
    border: 1px solid #E6ECF4;
    padding: 17px;
    border-radius: 14px;
}

hr {
    border-color: #E2E9F2;
}

.small-note {
    color: #718198;
    font-size: 12px;
}

</style>
""", unsafe_allow_html=True)


# ============================================================
# LOGO + HEADER
# ============================================================

def logo():
    st.sidebar.markdown("""
    <div class="logo-box">
        <div class="logo-symbol">🔐</div>
        <div>
            <div class="logo-title">CRPgraphie</div>
            <div class="logo-sub">CRYPTOGRAPHY LAB</div>
        </div>
    </div>
    """, unsafe_allow_html=True)

logo()


# ============================================================
# OUTILS CRYPTOGRAPHIQUES
# ============================================================

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def clean_text(text):
    return "".join(c for c in text.upper() if c in ALPHABET)


def egcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y


def mod_inverse(a, n):
    a %= n
    if math.gcd(a, n) != 1:
        raise ValueError("L'inverse modulaire n'existe pas.")
    return pow(a, -1, n)


# ---------------- César ----------------

def caesar_encrypt(text, k):
    result = ""
    for c in text.upper():
        if c in ALPHABET:
            result += ALPHABET[(ALPHABET.index(c) + k) % 26]
        else:
            result += c
    return result


def caesar_decrypt(text, k):
    return caesar_encrypt(text, -k)


# ---------------- Affine ----------------

def affine_encrypt(text, a, b):
    mod_inverse(a, 26)
    return "".join(
        ALPHABET[(a * ALPHABET.index(c) + b) % 26]
        if c in ALPHABET else c
        for c in text.upper()
    )


def affine_decrypt(text, a, b):
    inv = mod_inverse(a, 26)
    return "".join(
        ALPHABET[(inv * (ALPHABET.index(c) - b)) % 26]
        if c in ALPHABET else c
        for c in text.upper()
    )


# ---------------- Vigenère ----------------

def vigenere(text, key, decrypt=False):
    key = clean_text(key)
    if not key:
        raise ValueError("La clé doit contenir des lettres.")

    result = []
    j = 0

    for c in text.upper():
        if c in ALPHABET:
            p = ALPHABET.index(c)
            k = ALPHABET.index(key[j % len(key)])
            value = p - k if decrypt else p + k
            result.append(ALPHABET[value % 26])
            j += 1
        else:
            result.append(c)

    return "".join(result)


# ---------------- Hill ----------------

def hill_transform(text, matrix, decrypt=False):
    a, b = matrix[0]
    c, d = matrix[1]

    det = (a*d - b*c) % 26
    invdet = mod_inverse(det, 26)

    inverse = [
        [(d*invdet) % 26, (-b*invdet) % 26],
        [(-c*invdet) % 26, (a*invdet) % 26]
    ]

    mat = inverse if decrypt else [
        [a % 26, b % 26],
        [c % 26, d % 26]
    ]

    raw = clean_text(text)

    if len(raw) % 2:
        raw += "X"

    result = []

    for i in range(0, len(raw), 2):
        x = ALPHABET.index(raw[i])
        y = ALPHABET.index(raw[i+1])

        result.append(ALPHABET[(mat[0][0]*x + mat[0][1]*y) % 26])
        result.append(ALPHABET[(mat[1][0]*x + mat[1][1]*y) % 26])

    return "".join(result)


# ---------------- AES GCM ----------------

def aes_encrypt(data, bits=256):
    key = secrets.token_bytes(bits // 8)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return key, cipher.nonce, tag, ciphertext


def aes_decrypt(key, nonce, tag, ciphertext):
    return AES.new(
        key, AES.MODE_GCM, nonce=nonce
    ).decrypt_and_verify(ciphertext, tag)


# ---------------- DES / 3DES ----------------

def legacy_encrypt(data, algorithm):
    if algorithm == "DES":
        key = secrets.token_bytes(8)
        cipher = DES.new(key, DES.MODE_CBC)
    else:
        while True:
            try:
                key = DES3.adjust_key_parity(secrets.token_bytes(24))
                cipher = DES3.new(key, DES3.MODE_CBC)
                break
            except ValueError:
                continue

    encrypted = cipher.encrypt(pad(data, 8))
    return key, cipher.iv, encrypted


def legacy_decrypt(data, key, iv, algorithm):
    cls = DES if algorithm == "DES" else DES3
    cipher = cls.new(key, cls.MODE_CBC, iv)
    return unpad(cipher.decrypt(data), 8)


# ---------------- RSA hybride ----------------

def rsa_generate():
    key = RSA.generate(2048)
    private = key.export_key()
    public = key.publickey().export_key()
    return private, public


def rsa_encrypt(data, public_pem):
    public = RSA.import_key(public_pem)

    session_key = secrets.token_bytes(32)
    wrapped = PKCS1_OAEP.new(public).encrypt(session_key)

    cipher = AES.new(session_key, AES.MODE_GCM)
    encrypted, tag = cipher.encrypt_and_digest(data)

    return wrapped, cipher.nonce, tag, encrypted


def rsa_decrypt(payload, private_pem):
    wrapped, nonce, tag, encrypted = payload

    private = RSA.import_key(private_pem)
    key = PKCS1_OAEP.new(private).decrypt(wrapped)

    return AES.new(
        key, AES.MODE_GCM, nonce=nonce
    ).decrypt_and_verify(encrypted, tag)


# ---------------- ECC hybride ----------------

def ecc_generate():
    private = ec.generate_private_key(ec.SECP256R1())

    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
    )

    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )

    return private_pem, public_pem


def ecc_encrypt(data, public_pem):
    public = serialization.load_pem_public_key(public_pem)

    ephemeral = ec.generate_private_key(ec.SECP256R1())
    shared = ephemeral.exchange(ec.ECDH(), public)

    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"CRPgraphie"
    ).derive(shared)

    nonce = secrets.token_bytes(12)
    encrypted = AESGCM(key).encrypt(nonce, data, None)

    ephemeral_public = ephemeral.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )

    return ephemeral_public, nonce, encrypted


def ecc_decrypt(payload, private_pem):
    ephemeral_pem, nonce, encrypted = payload

    private = serialization.load_pem_private_key(
        private_pem, password=None
    )
    ephemeral = serialization.load_pem_public_key(ephemeral_pem)

    shared = private.exchange(ec.ECDH(), ephemeral)

    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"CRPgraphie"
    ).derive(shared)

    return AESGCM(key).decrypt(nonce, encrypted, None)


# ---------------- ElGamal pédagogique ----------------

def elgamal_parameters():
    p, g = 467, 2
    x = secrets.randbelow(p - 2) + 1
    y = pow(g, x, p)
    return p, g, x, y


def elgamal_encrypt(m, p, g, y):
    k = secrets.randbelow(p - 2) + 1
    return pow(g, k, p), (m * pow(y, k, p)) % p


def elgamal_decrypt(pair, p, x):
    a, b = pair
    shared = pow(a, x, p)
    return b * mod_inverse(shared, p) % p


# ============================================================
# CHIFFREMENT IMAGE : CARTE TENTE
# ============================================================

def tent_map(x0, r, length):
    seq = np.empty(length, dtype=np.float64)
    seq[0] = x0

    for i in range(1, length):
        if seq[i-1] < 0.5:
            seq[i] = r * seq[i-1]
        else:
            seq[i] = r * (1 - seq[i-1])

    return seq


def tent_image_encrypt(rgb, x0, r):
    h, w, _ = rgb.shape
    n = h * w

    if n < 256:
        raise ValueError("Image trop petite : minimum 256 pixels.")

    u = tent_map(x0, r, 2*n)

    k = (np.floor(u[:n] * 1e8) % 256).astype(np.uint8)
    l = (np.floor(u[n:] * 1e8) % 256).astype(np.uint8)

    c = (k % 2).astype(np.uint8)

    s1 = np.argsort(k[:256]).astype(np.uint8).reshape(16, 16)
    s2 = np.argsort(l[:256]).astype(np.uint8).reshape(16, 16)

    channels = [
        rgb[:, :, i].flatten().copy()
        for i in range(3)
    ]

    xor_rgb = np.bitwise_xor(
        np.bitwise_xor(channels[0][1:], channels[1][1:]),
        channels[2][1:]
    )

    iv = np.uint8(np.sum(xor_rgb) % 256)

    output = []

    for v in channels:
        v[0] ^= iv
        vc = np.zeros(n, dtype=np.uint8)
        vc[0] = v[0]

        for i in range(1, n):
            temp = int(v[i] ^ vc[i-1])
            box = s1 if c[i] == 0 else s2
            vc[i] = box[temp >> 4, temp & 15] ^ k[i]

        output.append(vc.reshape(h, w))

    return np.stack(output, axis=-1)


def tent_image_decrypt(encrypted, x0, r):
    h, w, _ = encrypted.shape
    n = h*w

    u = tent_map(x0, r, 2*n)

    k = (np.floor(u[:n] * 1e8) % 256).astype(np.uint8)
    l = (np.floor(u[n:] * 1e8) % 256).astype(np.uint8)
    c = (k % 2).astype(np.uint8)

    s1 = np.argsort(k[:256]).astype(np.uint8).reshape(16, 16)
    s2 = np.argsort(l[:256]).astype(np.uint8).reshape(16, 16)

    inverses = []

    for box in (s1, s2):
        inv = np.zeros(256, dtype=np.uint8)

        for rr in range(16):
            for cc in range(16):
                inv[int(box[rr, cc])] = (rr << 4) | cc

        inverses.append(inv)

    channels = [
        encrypted[:, :, i].flatten()
        for i in range(3)
    ]

    plain = []

    for vc in channels:
        v = np.zeros(n, dtype=np.uint8)
        v[0] = vc[0]

        for i in range(n-1, 0, -1):
            value = int(vc[i] ^ k[i])
            inv = inverses[0] if c[i] == 0 else inverses[1]
            v[i] = inv[value] ^ vc[i-1]

        plain.append(v)

    xor_rgb = np.bitwise_xor(
        np.bitwise_xor(plain[0][1:], plain[1][1:]),
        plain[2][1:]
    )

    iv = np.uint8(np.sum(xor_rgb) % 256)

    for v in plain:
        v[0] ^= iv

    return np.stack(
        [v.reshape(h, w) for v in plain],
        axis=-1
    )


# ============================================================
# IMAGE HELPERS
# ============================================================

def image_bytes(arr):
    buffer = io.BytesIO()
    Image.fromarray(arr.astype(np.uint8)).save(buffer, format="PNG")
    return buffer.getvalue()


def entropy(channel):
    counts = np.bincount(channel.ravel(), minlength=256)
    probabilities = counts[counts > 0] / channel.size
    return float(-np.sum(probabilities * np.log2(probabilities)))


def correlation(a, b):
    x = a.astype(float).ravel()
    y = b.astype(float).ravel()

    if np.std(x) == 0 or np.std(y) == 0:
        return 0.0

    return float(np.corrcoef(x, y)[0, 1])


def image_statistics(arr):
    values = []
    for i, name in enumerate(["Rouge", "Vert", "Bleu"]):
        values.append({
            "Canal": name,
            "Entropie": entropy(arr[:, :, i]),
            "Moyenne": float(np.mean(arr[:, :, i])),
            "Écart-type": float(np.std(arr[:, :, i]))
        })
    return pd.DataFrame(values)


# ============================================================
# NAVIGATION
# ============================================================

pages = [
    "Dashboard",
    "Cours de cryptographie",
    "Cryptographie symétrique",
    "Cryptographie asymétrique",
    "Chiffrement d'images",
    "Arithmétique cryptographique",
    "Fonctions de hachage"
]

st.sidebar.markdown("### NAVIGATION")
page = st.sidebar.radio("Explorer les modules", pages)

st.sidebar.markdown("---")
st.sidebar.markdown("**CRPgraphie v1.0**")
st.sidebar.caption("Plateforme pédagogique de cryptographie")
st.sidebar.caption("© 2026 — Cryptography Lab")


# ============================================================
# DASHBOARD
# ============================================================

if page == "Dashboard":

    st.markdown("""
    <div class="hero">
        <div class="hero-tag">CRYPTOGRAPHY LEARNING PLATFORM</div>
        <h1>Bienvenue dans CRPgraphie</h1>
        <p>
        Découvrez les principes de la cryptographie à travers des
        démonstrations interactives, des formules mathématiques
        et des visualisations.
        </p>
    </div>
    """, unsafe_allow_html=True)

    c1, c2, c3, c4 = st.columns(4)

    metrics = [
        ("Cryptage", "03", "🔐"),
        ("Algorithmes", "12+", "⚙️"),
        ("Fonctions mathématiques", "07+", "📚"),
        ("Visualisations", "06", "📊")
    ]

    for col, (label, value, icon) in zip(
        [c1, c2, c3, c4], metrics
    ):
        with col:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-icon">{icon}</div>
                <div class="metric-label">{label}</div>
                <div class="metric-value">{value}</div>
            </div>
            """, unsafe_allow_html=True)

    st.markdown("## Explorer les domaines")

    col1, col2, col3 = st.columns(3)

    cards = [
        (col1, "🔑", "Cryptographie symétrique",
         "AES, DES, 3DES, César, Vigenère, Affine et Hill."),
        (col2, "🔐", "Cryptographie asymétrique",
         "RSA, ECC et ElGamal."),
        (col3, "🖼️", "Chiffrement d'images",
         "AES-GCM, RSA hybride et carte chaotique Tente.")
    ]

    for col, icon, title, description in cards:
        with col:
            st.markdown(f"""
            <div class="info-card">
                <h3>{icon} {title}</h3>
                <p>{description}</p>
            </div>
            """, unsafe_allow_html=True)

    st.markdown("## Répartition des modules")

    df = pd.DataFrame({
        "Module": [
            "Symétrique", "Asymétrique",
            "Images", "Arithmétique", "Hachage"
        ],
        "Nombre de thèmes": [7, 3, 3, 5, 3]
    })

    fig = px.bar(
        df,
        x="Module",
        y="Nombre de thèmes",
        color="Module",
        title="Contenu pédagogique de la plateforme"
    )
    fig.update_layout(
        template="plotly_white",
        showlegend=False,
        height=350
    )
    st.plotly_chart(fig, use_container_width=True)

    st.info(
        "Sélectionnez un module dans le menu latéral "
        "pour commencer une démonstration."
    )


# ============================================================
# COURS
# ============================================================

elif page == "Cours de cryptographie":

    st.title("📚 Cours de cryptographie")

    chapter = st.selectbox(
        "Choisir un chapitre",
        [
            "Introduction",
            "Arithmétique cryptographique",
            "Cryptographie classique",
            "Cryptographie moderne",
            "Cryptographie des images",
            "Fonctions de hachage"
        ]
    )

    if chapter == "Introduction":
        st.subheader("Les deux grandes familles")

        st.markdown("### Cryptographie symétrique")
        st.latex(r"C=E_K(M) \qquad M=D_K(C)")
        st.write(
            "Une même clé secrète est utilisée pour chiffrer "
            "et déchiffrer le message."
        )

        st.markdown("### Cryptographie asymétrique")
        st.latex(
            r"C=E_{K_{pub}}(M)"
            r"\qquad M=D_{K_{priv}}(C)"
        )
        st.write(
            "Elle utilise une paire de clés : une clé publique "
            "et une clé privée."
        )

        st.markdown("### Comparaison")
        st.dataframe(pd.DataFrame({
            "Critère": ["Clés", "Vitesse", "Exemples"],
            "Symétrique": [
                "Une clé secrète",
                "Rapide",
                "AES, DES, Vigenère"
            ],
            "Asymétrique": [
                "Publique et privée",
                "Plus coûteuse",
                "RSA, ECC, ElGamal"
            ]
        }), use_container_width=True)

    elif chapter == "Arithmétique cryptographique":
        st.subheader("Notions mathématiques")

        formulas = [
            ("Division euclidienne", r"a=bq+r,\quad 0\leq r<b"),
            ("Congruence", r"a\equiv b\pmod n"),
            ("PGCD", r"\gcd(a,b)"),
            ("Inverse modulaire", r"ab\equiv1\pmod n"),
            ("Exponentiation", r"a^k\bmod n")
        ]

        for name, formula in formulas:
            st.markdown(f"**{name}**")
            st.latex(formula)

    elif chapter == "Cryptographie classique":
        st.subheader("Les méthodes classiques")

        st.markdown("""
        - **Transposition :** modification de l'ordre des caractères.
        - **Substitution monoalphabétique :** remplacement d'un caractère par un autre.
        - **Substitution polyalphabétique :** utilisation de plusieurs substitutions.
        - **Substitution polygraphique :** chiffrement de groupes de caractères.
        """)

        st.latex(r"C=(P+k)\bmod26")
        st.latex(r"C=(aP+b)\bmod26")
        st.latex(r"C_i=(P_i+K_i)\bmod26")
        st.latex(r"C=KP\bmod26")

    elif chapter == "Cryptographie moderne":
        st.subheader("DES et AES")

        st.markdown("**DES**")
        st.write("Bloc de 64 bits, clé effective de 56 bits et 16 tours de Feistel.")

        st.markdown("**AES**")
        st.write("""
        AES travaille sur des blocs de 128 bits.
        Les tailles de clés sont 128, 192 et 256 bits.
        """)
        st.latex(
            r"\text{SubBytes}\rightarrow\text{ShiftRows}"
            r"\rightarrow\text{MixColumns}"
            r"\rightarrow\text{AddRoundKey}"
        )

        st.markdown("**RSA**")
        st.latex(r"n=pq,\quad \varphi(n)=(p-1)(q-1)")
        st.latex(r"ed\equiv1\pmod{\varphi(n)}")
        st.latex(r"C=M^e\bmod n")

    elif chapter == "Cryptographie des images":
        st.subheader("Principes du chiffrement d'images")

        st.latex(r"C=P\oplus K")
        st.latex(r"P=C\oplus K")
        st.latex(
            r"x_{n+1}=\begin{cases}"
            r"rx_n & x_n<0.5\\"
            r"r(1-x_n)&x_n\geq0.5"
            r"\end{cases}"
        )

        st.write("""
        Les principales étapes sont la génération des séquences
        chaotiques, la permutation des pixels, la substitution
        et la diffusion.
        """)

    else:
        st.subheader("Fonctions de hachage")
        st.latex(r"H(M)=h")
        st.write("""
        Une fonction de hachage produit une empreinte de taille fixe.
        Ses propriétés importantes sont la résistance à la préimage,
        la résistance aux collisions et l'effet avalanche.
        """)
        st.markdown("""
        - MD5 : 128 bits.
        - SHA-256 : 256 bits.
        - SHA-512 : 512 bits.
        """)


# ============================================================
# CRYPTOGRAPHIE SYMETRIQUE
# ============================================================

elif page == "Cryptographie symétrique":

    st.title("🔑 Cryptographie symétrique")
    st.latex(r"C=E_K(M)\qquad M=D_K(C)")

    st.write(
        "La même clé secrète est utilisée pour le chiffrement "
        "et le déchiffrement."
    )

    method = st.selectbox(
        "Choisir un algorithme",
        [
            "César", "Affine", "Vigenère", "Hill 2×2",
            "AES-GCM", "DES", "3DES"
        ]
    )

    operation = st.radio(
        "Opération",
        ["Chiffrer", "Déchiffrer"],
        horizontal=True
    )

    text_input = st.text_area("Message", "BONJOUR")

    if method == "César":

        k = st.number_input("Clé k", 0, 25, 3)

        st.latex(r"C=(P+k)\bmod26")
        st.latex(r"P=(C-k)\bmod26")

        if st.button("Exécuter César"):
            result = (
                caesar_encrypt(text_input, int(k))
                if operation == "Chiffrer"
                else caesar_decrypt(text_input, int(k))
            )
            st.success(result)

    elif method == "Affine":

        a = st.number_input("Clé a", value=5)
        b = st.number_input("Clé b", value=8)

        st.latex(r"C=(aP+b)\bmod26")
        st.latex(r"P=a^{-1}(C-b)\bmod26")
        st.caption("Condition : PGCD(a,26) = 1.")

        if st.button("Exécuter Affine"):
            try:
                result = (
                    affine_encrypt(text_input, int(a), int(b))
                    if operation == "Chiffrer"
                    else affine_decrypt(text_input, int(a), int(b))
                )
                st.success(result)
                st.write("Inverse de a :", mod_inverse(int(a), 26))
            except Exception as e:
                st.error(str(e))

    elif method == "Vigenère":

        key = st.text_input("Clé", "CLE")

        st.latex(r"C_i=(P_i+K_i)\bmod26")
        st.latex(r"P_i=(C_i-K_i)\bmod26")

        if st.button("Exécuter Vigenère"):
            try:
                st.success(
                    vigenere(
                        text_input,
                        key,
                        operation == "Déchiffrer"
                    )
                )
            except Exception as e:
                st.error(str(e))

    elif method == "Hill 2×2":

        c1, c2 = st.columns(2)

        with c1:
            a = st.number_input("a", value=3)
            b = st.number_input("b", value=3)

        with c2:
            c = st.number_input("c", value=2)
            d = st.number_input("d", value=5)

        st.latex(r"C=KP\bmod26")
        st.latex(r"P=K^{-1}C\bmod26")
        st.latex(r"\gcd(\det(K),26)=1")

        if st.button("Exécuter Hill"):
            try:
                result = hill_transform(
                    text_input,
                    [[int(a), int(b)], [int(c), int(d)]],
                    operation == "Déchiffrer"
                )
                st.success(result)
            except Exception as e:
                st.error(str(e))

    elif method == "AES-GCM":

        bits = st.selectbox("Taille de clé AES", [128, 192, 256])

        st.latex(r"C=\operatorname{AES\mbox{-}GCM}_K(M)")
        st.caption("AES-GCM assure le chiffrement et l'authentification.")

        if operation == "Chiffrer":

            if st.button("Chiffrer avec AES"):
                key, nonce, tag, ct = aes_encrypt(
                    text_input.encode("utf-8"), bits
                )

                package = nonce + tag + ct

                st.session_state["aes_key"] = key

                st.success("Message chiffré.")
                st.code(base64.b64encode(package).decode())
                st.code("Clé secrète : " + base64.b64encode(key).decode())

                st.download_button(
                    "Télécharger le résultat",
                    package,
                    "message_aes.bin"
                )

        else:

            key_text = st.text_input("Clé Base64")
            package_text = st.text_area("Données chiffrées Base64")

            if st.button("Déchiffrer AES"):
                try:
                    key = base64.b64decode(key_text)
                    raw = base64.b64decode(package_text)

                    plain = aes_decrypt(
                        key, raw[:16], raw[16:32], raw[32:]
                    )

                    st.success(plain.decode("utf-8"))

                except Exception as e:
                    st.error("Déchiffrement impossible : " + str(e))

    else:

        st.warning(
            "DES et 3DES sont des algorithmes historiques. "
            "Ils ne sont pas recommandés pour protéger de nouvelles données."
        )

        if operation == "Chiffrer":

            if st.button("Chiffrer le message"):
                try:
                    key, iv, encrypted = legacy_encrypt(
                        text_input.encode(), method
                    )

                    package = iv + encrypted

                    st.code(
                        "Clé : " + base64.b64encode(key).decode()
                    )
                    st.code(
                        "IV + données : " + base64.b64encode(package).decode()
                    )

                    st.download_button(
                        "Télécharger",
                        package,
                        "message_legacy.bin"
                    )

                except Exception as e:
                    st.error(str(e))

        else:

            key_text = st.text_input("Clé Base64")
            package_text = st.text_area("IV + données Base64")

            if st.button("Déchiffrer le message"):
                try:
                    key = base64.b64decode(key_text)
                    raw = base64.b64decode(package_text)

                    plain = legacy_decrypt(
                        raw[8:], key, raw[:8], method
                    )

                    st.success(plain.decode("utf-8"))

                except Exception as e:
                    st.error(str(e))


# ============================================================
# CRYPTOGRAPHIE ASYMETRIQUE
# ============================================================

elif page == "Cryptographie asymétrique":

    st.title("🔐 Cryptographie asymétrique")
    st.latex(
        r"C=E_{K_{pub}}(M)"
        r"\qquad M=D_{K_{priv}}(C)"
    )

    method = st.selectbox(
        "Algorithme",
        ["RSA hybride", "ECC hybride", "ElGamal pédagogique"]
    )

    if method == "RSA hybride":

        st.subheader("RSA")
        st.latex(r"n=pq")
        st.latex(r"\varphi(n)=(p-1)(q-1)")
        st.latex(r"ed\equiv1\pmod{\varphi(n)}")
        st.latex(r"C=M^e\bmod n")
        st.latex(r"M=C^d\bmod n")

        st.info(
            "Pour les fichiers et les longs messages, RSA protège "
            "une clé AES ; AES-GCM chiffre les données."
        )

        if st.button("Générer les clés RSA"):

            private, public = rsa_generate()

            st.session_state["rsa_private"] = private
            st.session_state["rsa_public"] = public

        if "rsa_public" in st.session_state:

            st.download_button(
                "Télécharger la clé publique",
                st.session_state["rsa_public"],
                "rsa_public.pem"
            )

            st.download_button(
                "Télécharger la clé privée",
                st.session_state["rsa_private"],
                "rsa_private.pem"
            )

        operation = st.radio(
            "Opération RSA",
            ["Chiffrer", "Déchiffrer"],
            horizontal=True
        )

        if operation == "Chiffrer":

            public_file = st.file_uploader(
                "Importer la clé publique PEM",
                type=["pem"]
            )

            message = st.text_area("Message", "Bonjour")

            if st.button("Chiffrer RSA") and public_file:

                try:
                    payload = rsa_encrypt(
                        message.encode(),
                        public_file.read()
                    )

                    wrapped, nonce, tag, ct = payload

                    package = (
                        b"CRSA1"
                        + len(wrapped).to_bytes(2, "big")
                        + wrapped + nonce + tag + ct
                    )

                    st.success("Chiffrement RSA hybride terminé.")

                    st.download_button(
                        "Télécharger le fichier chiffré",
                        package,
                        "rsa_message.bin"
                    )

                except Exception as e:
                    st.error(str(e))

        else:

            private_file = st.file_uploader(
                "Importer la clé privée PEM",
                type=["pem"]
            )

            encrypted_file = st.file_uploader(
                "Importer le fichier chiffré"
            )

            if st.button("Déchiffrer RSA") and private_file and encrypted_file:

                try:
                    raw = encrypted_file.read()

                    size = int.from_bytes(raw[5:7], "big")

                    wrapped = raw[7:7+size]
                    nonce = raw[7+size:23+size]
                    tag = raw[23+size:39+size]
                    ct = raw[39+size:]

                    plain = rsa_decrypt(
                        (wrapped, nonce, tag, ct),
                        private_file.read()
                    )

                    st.success(plain.decode("utf-8"))

                except Exception as e:
                    st.error(str(e))

    elif method == "ECC hybride":

        st.subheader("Cryptographie à courbes elliptiques")

        st.latex(r"S=ECDH(sk_{priv},pk_{ephemeral})")
        st.latex(r"K=HKDF(S)")
        st.latex(r"C=AES\mbox{-}GCM_K(M)")

        st.write(
            "ECC permet d'établir une clé partagée avec ECDH. "
            "Cette clé est ensuite utilisée par AES-GCM."
        )

        if st.button("Générer les clés ECC"):

            private, public = ecc_generate()

            st.session_state["ecc_private"] = private
            st.session_state["ecc_public"] = public

        if "ecc_public" in st.session_state:

            st.download_button(
                "Clé publique ECC",
                st.session_state["ecc_public"],
                "ecc_public.pem"
            )

            st.download_button(
                "Clé privée ECC",
                st.session_state["ecc_private"],
                "ecc_private.pem"
            )

        operation = st.radio(
            "Opération ECC",
            ["Chiffrer", "Déchiffrer"],
            horizontal=True
        )

        if operation == "Chiffrer":

            public_file = st.file_uploader(
                "Clé publique ECC PEM",
                type=["pem"]
            )

            message = st.text_area("Message ECC", "Bonjour")

            if st.button("Chiffrer ECC") and public_file:

                try:
                    ephemeral, nonce, encrypted = ecc_encrypt(
                        message.encode(),
                        public_file.read()
                    )

                    package = (
                        len(ephemeral).to_bytes(4, "big")
                        + ephemeral + nonce + encrypted
                    )

                    st.download_button(
                        "Télécharger paquet ECC",
                        package,
                        "ecc_message.bin"
                    )

                except Exception as e:
                    st.error(str(e))

        else:

            private_file = st.file_uploader(
                "Clé privée ECC PEM",
                type=["pem"]
            )

            encrypted_file = st.file_uploader(
                "Paquet ECC"
            )

            if st.button("Déchiffrer ECC") and private_file and encrypted_file:

                try:
                    raw = encrypted_file.read()
                    size = int.from_bytes(raw[:4], "big")

                    payload = (
                        raw[4:4+size],
                        raw[4+size:16+size],
                        raw[16+size:]
                    )

                    plain = ecc_decrypt(
                        payload,
                        private_file.read()
                    )

                    st.success(plain.decode("utf-8"))

                except Exception as e:
                    st.error(str(e))

    else:

        st.warning(
            "ElGamal est ici une démonstration sur petits nombres, "
            "et non un système de production."
        )

        p, g, x, y = elgamal_parameters()

        st.latex(r"y=g^x\bmod p")
        st.latex(r"(c_1,c_2)=(g^k,my^k)\bmod p")
        st.latex(r"m=c_2(c_1^x)^{-1}\bmod p")

        st.write("p =", p, "| g =", g)
        st.write("Clé publique y =", y)

        m = st.number_input("Nombre à chiffrer", 0, p-1, 123)

        if st.button("Exécuter ElGamal"):

            pair = elgamal_encrypt(int(m), p, g, y)
            decoded = elgamal_decrypt(pair, p, x)

            st.write("Résultat chiffré :", pair)
            st.success("Résultat déchiffré : " + str(decoded))


# ============================================================
# CHIFFREMENT D'IMAGES
# ============================================================

elif page == "Chiffrement d'images":

    st.title("🖼️ Chiffrement et analyse des images")

    uploaded = st.file_uploader(
        "Importer une image",
        type=["png", "jpg", "jpeg", "bmp", "tif"]
    )

    method = st.selectbox(
        "Méthode",
        [
            "AES-256-GCM",
            "Carte chaotique Tente",
            "RSA hybride"
        ]
    )

    if uploaded:

        img = Image.open(uploaded).convert("RGB")
        original = np.asarray(img, dtype=np.uint8)

        st.markdown("### Image originale")

        st.image(
            img,
            caption=f"{img.width} × {img.height} pixels",
            width=450
        )

        if method == "AES-256-GCM":

            st.latex(r"C=AES\mbox{-}GCM_K(P)")

            st.markdown("""
            **Étapes :**
            1. Conversion de l'image en octets.
            2. Génération d'une clé AES-256.
            3. Chiffrement authentifié.
            4. Stockage du nonce et du tag.
            """)

            operation = st.radio(
                "Opération",
                ["Chiffrer", "Déchiffrer"],
                horizontal=True,
                key="aes_img_op"
            )

            if operation == "Chiffrer":

                if st.button("Chiffrer l'image AES"):

                    key, nonce, tag, ct = aes_encrypt(
                        image_bytes(original), 256
                    )

                    package = b"IMGA1" + nonce + tag + ct

                    st.session_state["img_aes_key"] = key

                    st.success("Image chiffrée avec AES-256-GCM.")

                    st.code(
                        base64.b64encode(key).decode(),
                        language="text"
                    )

                    st.download_button(
                        "Télécharger l'image chiffrée",
                        package,
                        "image_aes_chiffree.bin"
                    )

            else:

                key_text = st.text_input("Clé AES Base64")
                encrypted_file = st.file_uploader(
                    "Fichier image chiffré",
                    key="aes_img_file"
                )

                if st.button("Déchiffrer l'image AES") and encrypted_file:

                    try:
                        raw = encrypted_file.read()

                        if not raw.startswith(b"IMGA1"):
                            raise ValueError("Format de fichier invalide.")

                        key = base64.b64decode(key_text)
                        plain = aes_decrypt(
                            key,
                            raw[5:17],
                            raw[17:33],
                            raw[33:]
                        )

                        restored = Image.open(
                            io.BytesIO(plain)
                        ).convert("RGB")

                        st.image(restored, caption="Image déchiffrée")

                        st.download_button(
                            "Télécharger l'image restaurée",
                            plain,
                            "image_dechiffree.png"
                        )

                    except Exception as e:
                        st.error(str(e))

        elif method == "Carte chaotique Tente":

            x0 = st.number_input(
                "Valeur initiale x₀",
                min_value=0.000001,
                max_value=0.499999,
                value=0.234567,
                format="%.6f"
            )

            r = st.number_input(
                "Paramètre r",
                min_value=1.000001,
                max_value=1.999999,
                value=1.999999,
                format="%.6f"
            )

            st.latex(
                r"x_{n+1}=\begin{cases}"
                r"rx_n & x_n<0.5\\"
                r"r(1-x_n)&x_n\geq0.5"
                r"\end{cases}"
            )

            st.latex(r"K_i=\lfloor10^8u_i\rfloor\bmod256")
            st.latex(r"C_i=S_i(P_i\oplus C_{i-1})\oplus K_i")

            st.markdown("""
            **Étapes :**
            1. Génération de la séquence chaotique.
            2. Construction des clés et S-Boxes.
            3. Application du XOR.
            4. Substitution et diffusion.
            """)

            if st.button("Exécuter le chiffrement Tente"):

                try:
                    encrypted = tent_image_encrypt(
                        original, float(x0), float(r)
                    )

                    decrypted = tent_image_decrypt(
                        encrypted, float(x0), float(r)
                    )

                    a, b, c = st.columns(3)

                    with a:
                        st.image(original, caption="Originale")

                    with b:
                        st.image(encrypted, caption="Chiffrée")

                    with c:
                        st.image(decrypted, caption="Déchiffrée")

                    st.success(
                        "Déchiffrement correct : "
                        + str(np.array_equal(original, decrypted))
                    )

                    st.download_button(
                        "Télécharger l'image chiffrée",
                        image_bytes(encrypted),
                        "image_tente.png"
                    )

                    st.download_button(
                        "Télécharger l'image déchiffrée",
                        image_bytes(decrypted),
                        "image_tente_dechiffree.png"
                    )

                    st.markdown("### Analyse statistique")

                    original_stats = image_statistics(original)
                    encrypted_stats = image_statistics(encrypted)

                    st.dataframe(
                        pd.concat(
                            [
                                original_stats.assign(Type="Originale"),
                                encrypted_stats.assign(Type="Chiffrée")
                            ],
                            ignore_index=True
                        ),
                        use_container_width=True
                    )

                    st.markdown("### Comparaison de l'entropie")

                    df = pd.DataFrame({
                        "Canal": ["Rouge", "Vert", "Bleu"],
                        "Originale": [
                            entropy(original[:, :, i])
                            for i in range(3)
                        ],
                        "Chiffrée": [
                            entropy(encrypted[:, :, i])
                            for i in range(3)
                        ]
                    })

                    fig = go.Figure()

                    fig.add_trace(go.Bar(
                        x=df["Canal"],
                        y=df["Originale"],
                        name="Originale"
                    ))

                    fig.add_trace(go.Bar(
                        x=df["Canal"],
                        y=df["Chiffrée"],
                        name="Chiffrée"
                    ))

                    fig.update_layout(
                        barmode="group",
                        template="plotly_white",
                        title="Entropie des canaux RGB"
                    )

                    st.plotly_chart(
                        fig,
                        use_container_width=True
                    )

                    st.markdown("### Histogrammes des pixels")

                    fig, axes = plt.subplots(2, 3, figsize=(14, 6))

                    for i in range(3):
                        axes[0, i].hist(
                            original[:, :, i].ravel(),
                            bins=256,
                            range=(0, 256)
                        )
                        axes[0, i].set_title(
                            ["Rouge original", "Vert original", "Bleu original"][i]
                        )

                        axes[1, i].hist(
                            encrypted[:, :, i].ravel(),
                            bins=256,
                            range=(0, 256)
                        )
                        axes[1, i].set_title(
                            ["Rouge chiffré", "Vert chiffré", "Bleu chiffré"][i]
                        )

                    plt.tight_layout()
                    st.pyplot(fig)
                    plt.close(fig)

                    st.markdown("### Corrélation des pixels voisins")

                    correlations = []

                    for i, channel in enumerate(["Rouge", "Vert", "Bleu"]):
                        correlations.append({
                            "Canal": channel,
                            "Originale": correlation(
                                original[:, :, i][:, :-1],
                                original[:, :, i][:, 1:]
                            ),
                            "Chiffrée": correlation(
                                encrypted[:, :, i][:, :-1],
                                encrypted[:, :, i][:, 1:]
                            )
                        })

                    corr_df = pd.DataFrame(correlations)
                    st.dataframe(corr_df, use_container_width=True)

                    fig = px.bar(
                        corr_df,
                        x="Canal",
                        y=["Originale", "Chiffrée"],
                        barmode="group",
                        title="Corrélation horizontale des pixels"
                    )

                    fig.update_layout(template="plotly_white")
                    st.plotly_chart(fig, use_container_width=True)

                except Exception as e:
                    st.error(str(e))

        else:

            st.latex(
                r"K_s\leftarrow random"
                r"\qquad C_s=AES\mbox{-}GCM_{K_s}(Image)"
            )
            st.latex(r"C_K=RSA\mbox{-}OAEP_{K_{pub}}(K_s)")

            st.info(
                "RSA protège la clé AES. AES-GCM chiffre les octets "
                "de l'image."
            )

            public_file = st.file_uploader(
                "Clé publique RSA PEM",
                type=["pem"],
                key="img_rsa_public"
            )

            if st.button("Chiffrer l'image avec RSA hybride") and public_file:

                try:
                    wrapped, nonce, tag, encrypted = rsa_encrypt(
                        image_bytes(original),
                        public_file.read()
                    )

                    package = (
                        b"IRSA1"
                        + len(wrapped).to_bytes(2, "big")
                        + wrapped + nonce + tag + encrypted
                    )

                    st.success("Image chiffrée avec RSA hybride.")

                    st.download_button(
                        "Télécharger l'image chiffrée",
                        package,
                        "image_rsa_chiffree.bin"
                    )

                except Exception as e:
                    st.error(str(e))

    st.info(
        "AES et RSA hybride produisent des fichiers binaires chiffrés "
        "(.bin), et non des images PNG directement affichables."
    )


# ============================================================
# ARITHMETIQUE CRYPTOGRAPHIQUE
# ============================================================

elif page == "Arithmétique cryptographique":

    st.title("🧮 Arithmétique cryptographique")

    topic = st.selectbox(
        "Choisir un outil",
        [
            "Division euclidienne",
            "PGCD et algorithme d'Euclide",
            "Inverse modulaire",
            "Exponentiation modulaire",
            "Matrice inverse modulo 26"
        ]
    )

    if topic == "Division euclidienne":

        a = st.number_input("Nombre a", value=247)
        b = st.number_input("Nombre b", min_value=1, value=17)

        st.latex(r"a=bq+r,\quad 0\leq r<b")

        if st.button("Calculer la division"):

            q, r = divmod(int(a), int(b))

            st.success(
                f"{a} = {b} × {q} + {r}"
            )

            st.metric("Reste modulo", r)

    elif topic == "PGCD et algorithme d'Euclide":

        a = st.number_input("a", value=252)
        b = st.number_input("b", value=198)

        st.latex(r"\gcd(a,b)")

        if st.button("Calculer PGCD"):

            g, x, y = egcd(int(a), int(b))

            st.success(f"PGCD = {g}")

            st.write(
                f"Bézout : {a} × ({x}) + {b} × ({y}) = {g}"
            )

    elif topic == "Inverse modulaire":

        a = st.number_input("a", value=3)
        n = st.number_input("Modulo n", min_value=2, value=7)

        st.latex(r"ab\equiv1\pmod n")

        if st.button("Calculer inverse"):

            try:
                inv = mod_inverse(int(a), int(n))
                st.success(f"Inverse = {inv}")
            except Exception as e:
                st.error(str(e))

    elif topic == "Exponentiation modulaire":

        a = st.number_input("Base", value=3)
        k = st.number_input("Exposant", value=13)
        n = st.number_input("Modulo", min_value=2, value=17)

        st.latex(r"a^k\bmod n")

        if st.button("Calculer"):

            result = pow(int(a), int(k), int(n))

            st.success(f"Résultat = {result}")

    else:

        a = st.number_input("a", value=3)
        b = st.number_input("b", value=3)
        c = st.number_input("c", value=2)
        d = st.number_input("d", value=5)

        st.latex(
            r"A^{-1}=(\det A)^{-1}"
            r"\begin{pmatrix}d&-b\\-c&a\end{pmatrix}"
            r"\pmod{26}"
        )

        if st.button("Calculer la matrice inverse"):

            try:

                det = (int(a)*int(d) - int(b)*int(c)) % 26
                invdet = mod_inverse(det, 26)

                matrix = [
                    [(int(d)*invdet) % 26, (-int(b)*invdet) % 26],
                    [(-int(c)*invdet) % 26, (int(a)*invdet) % 26]
                ]

                st.success(f"Déterminant modulo 26 : {det}")
                st.write("Matrice inverse :", matrix)

            except Exception as e:
                st.error(str(e))


# ============================================================
# FONCTIONS DE HACHAGE
# ============================================================

elif page == "Fonctions de hachage":

    st.title("#️⃣ Fonctions de hachage")

    st.latex(r"H(M)=h")

    st.write(
        "Une fonction de hachage transforme un message "
        "en une empreinte numérique de taille fixe."
    )

    message = st.text_area("Message à hacher", "Bonjour CRPgraphie")

    algorithm = st.selectbox(
        "Algorithme",
        ["MD5", "SHA-256", "SHA-512"]
    )

    if st.button("Calculer le hash"):

        data = message.encode("utf-8")

        if algorithm == "MD5":
            digest = hashlib.md5(data).hexdigest()
            st.warning(
                "MD5 est vulnérable aux collisions. "
                "Ne pas l'utiliser pour la sécurité."
            )

        elif algorithm == "SHA-256":
            digest = hashlib.sha256(data).hexdigest()

        else:
            digest = hashlib.sha512(data).hexdigest()

        st.markdown("### Empreinte générée")
        st.code(digest)

        c1, c2 = st.columns(2)

        c1.metric("Longueur en bits", len(digest) * 4)
        c2.metric("Longueur en caractères", len(digest))

        st.download_button(
            "Télécharger l'empreinte",
            digest,
            "empreinte.txt"
        )

    st.markdown("### Propriétés du hachage")

    properties = pd.DataFrame({
        "Propriété": [
            "Résistance à la préimage",
            "Résistance aux collisions",
            "Effet avalanche",
            "Taille fixe"
        ],
        "Description": [
            "Difficile de retrouver le message original.",
            "Difficile de trouver deux messages avec le même hash.",
            "Une petite modification change fortement le résultat.",
            "La longueur du hash reste constante."
        ]
    })

    st.dataframe(properties, use_container_width=True)


# ============================================================
# FOOTER
# ============================================================

st.markdown("---")

st.markdown("""
<div style="text-align:center; padding:15px;">
    <div style="font-size:18px; font-weight:800; color:#172B4D;">
        🔐 CRPgraphie
    </div>
    <div style="font-size:12px; color:#718198;">
        Interactive Cryptography Learning Platform
    </div>
    <div style="font-size:11px; color:#9AA8B9; margin-top:7px;">
        © 2026 — Educational Cryptography Project
    </div>
</div>
""", unsafe_allow_html=True)
