import json
from base64 import b64decode, b64encode
import os
import re
import time
import platform
from datetime import datetime
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

# -- CONSTANTS --
# Key used by both local machine and the PI as final encryption before sending over network
K_SHARED  = b'abcdefabcdefabcdefabcdefabcdef12'  
# Local key used to securely encrypt/decrypt files so only the owner can read
K_LOCAL   = b'12345678901234567890123456789012' 

CLIENT_ID = "client1"
SERVER_ID = "server1"

# Raspberry pi bluetooth MAC/channel for communicating
PI_MAC    = "B8:27:EB:1B:37:EC"  
RFCOMM_CH = 1

# Local file-map: fileID -> {H(file content), location, original_name}
# UNENCRYPTED FOR DEMO PURPOSES ONLY – in production, this should be encrypted w/ K_LOCAL
FILEMAP_PATH = "filemap.txt"

# Where non-owned files will be stored when this node = server 
STORAGE_DIR = "secure_storage"

# Stores old nonces from message sequence to prevent replay attacks
used_nonces = set()
# In-memory index mapping fileID -> {clientID, server_store_file_id} for lookups
storage = {}
# Stores all events in current message sequence for easy tracking/printing
event_log = []

# Only Linux/Pi OS devices can listen for a Bluetooth cxn
def can_listen_bluetooth():
    return platform.system() == "Linux"

# -- Basic helper functions --
# Convert bytes -> Base64-encoded string 
def b64(x):    
    return b64encode(x).decode()

# Convert Base64-encoded string -> original bytes
def b64d(x):
    return b64decode(x)

# Return SHA256 hash of data as bytes
def sha256(d): 
    return SHA256.new(d).digest()

# Convert dictionary to json bytes so that order is consistent (dicts are unordered and can screw up 
# hashing/encryption)
def stable_json_bytes(d):
    return json.dumps(d, sort_keys=True, separators=(',', ':')).encode()

# Return Python dict of all files stored in filemap.txt
def load_filemap():
    if not os.path.exists(FILEMAP_PATH):
        return {}
    with open(FILEMAP_PATH, "r") as file:
        return json.load(file)

# Write the filemap dictionary back to filemap.txt
def save_filemap(filemap):
    with open(FILEMAP_PATH, "w") as file:
        json.dump(filemap, file, indent=2)

# Convert hashed local file ID into one that can be stored on the server (no filename err chars)
def make_server_store_file_id(local_fileID):
    return re.sub(r'[^A-Za-z0-9]', '_', local_fileID)

"""
How files are stored on the server:
    - Split into 3 parts for easy access/parsing:
        - .file_content: The encrypted file contents (C)
        - .eh: The encrypted hash of the file contents (EH)
        - .details: Stores the owner ID (clientID), hashed ciphertext (H_cipher),
          and the original fileID (H(plaintext of file contents))
"""
# With that in mind ^, this function creates the 3 separate file paths
def _paths(server_store_file_id):
    base = os.path.join(STORAGE_DIR, server_store_file_id)
    return base + ".file_content", base + ".eh", base + ".details"

# Store encrypted file components to server under secure_storage dir 
def store_to_server(fileID, clientID, c, eh, H_cipher):
    # Create storage dir on server if DNE
    os.makedirs(STORAGE_DIR, exist_ok=True)
    # Generate unique id for storing the file on the server
    server_store_file_id = make_server_store_file_id(fileID)
    content_path, eh_path, details_path = _paths(server_store_file_id)
    # Write encrypted file contents to .file_content (C)
    with open(content_path, "wb") as file:
        file.write(c)
    # Write encrypted hash to .eh
    with open(eh_path, "wb") as file:
        file.write(eh)
    # Write rest of items to .details
    details = {"clientID": clientID, "H_cipher": b64(H_cipher), "fileID": fileID}
    with open(details_path, "w") as file:
        json.dump(details, file)
    return server_store_file_id

# Read file components back from server's secure_storage dir
def read_from_server(server_store_file_id):
    # Build accurate paths to all 3 files on server using the server_store_file_id
    content_path, eh_path, details_path = _paths(server_store_file_id)
    # C
    with open(content_path, "rb") as file:
        c = file.read()
    # EH
    with open(eh_path, "rb") as file:
        eh = file.read()
    # clientID, H_cipher, fileID (initial, client side one)
    with open(details_path, "r") as file:
        details = json.load(file)

    # Have to convert Hcipher to bytes for transport
    return c, eh, b64d(details["H_cipher"])

# Remove all 3 files from server upon client confirm
def del_files_from_server(server_store_file_id):
    for path in _paths(server_store_file_id):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass

# Runs on server init to load a dictionary in the form fileId : {clientID, server_store_file_id}
# for all foreign files stored on the server
def load_storage_index():
    global storage
    # If storage dir DNE, no files on server -> no storage to populate
    if not os.path.isdir(STORAGE_DIR):
        return
    for file_name in os.listdir(STORAGE_DIR):
        # Only process .details files
        if file_name.endswith(".details"):
            details_path = os.path.join(STORAGE_DIR, file_name)
            try:
                with open(details_path, "r") as file:
                    details = json.load(file)
                fileID = details["fileID"]
                # Rebuild server_store_file_id from fileID
                server_store_file_id = make_server_store_file_id(fileID)
                # Create entry for this file
                storage[fileID] = {"clientID": details["clientID"], "server_store_file_id": server_store_file_id}
            except Exception as e:
                print("Could not load details file", file_name, e)
    print(len(storage), "file(s) found on server!")

# Append an event entry to event_log and print it
def log_event(event_type, client_id, nonce, extra=None):
    # Guaranteed fields
    entry = {
        "timestamp": datetime.now().isoformat(),
        "event":     event_type,
        "serverID":  SERVER_ID,
        "clientID":  client_id,
        "nonce":     nonce
    }
    # Add extra field (ex: N2, ...) into the entry if provided
    if extra:
        entry.update(extra)
    event_log.append(entry)

    print("LOG:", event_type, "| client =", client_id)


# -- Socket helper functions --
# Send data over socket
def send_all(sock, data):
    # 4 byte rep of data size (used for data reading allocation)
    sock.send(len(data).to_bytes(4))
    # Actual data
    sock.sendall(data)

# Read all data sent over the socket
def recv_all(sock):
    raw_len = b''
    # STEP 1: Get length of incoming msg
    while len(raw_len) < 4:
        chunk = sock.recv(4 - len(raw_len))
        if not chunk:
            raise ConnectionError("Connection closed while reading length")
        raw_len += chunk
    
    msg_len = int.from_bytes(raw_len)
    
    # STEP 2: Get actual data sent and return as byte str
    data = b''
    while len(data) < msg_len:
        # Get as much data as possible per recv
        chunk = sock.recv(min(1024, msg_len - len(data)))
        if not chunk:
            raise ConnectionError("Connection closed while reading body")
        data += chunk
    return data

# Create a Bluetooth socket based on the user's OS
def make_bt_socket():
    if platform.system() == "Windows":
        import socket
        return socket.socket(32, __import__('socket').SOCK_STREAM,
                             __import__('socket').BTPROTO_RFCOMM)
    else:
        import bluetooth
        return bluetooth.BluetoothSocket(bluetooth.RFCOMM)

# Connect client to server via Bluetooth MAC and return the open socket
def connect_to_server(mac):
    print("Connecting to", mac)
    sock = make_bt_socket()
    sock.connect((mac, RFCOMM_CH))
    # Ensures any action that takes over 2 mins on socket throws err
    sock.settimeout(120)
    print("Connected!")
    # Gives cxn a moment to officially establish before action 
    # TODO: Make async based on cond. ?
    time.sleep(1)
    return sock

# Server waits for client, accepting the connection once reached
# LINUX/PI ONLY
def listen_for_client():

    # Ensures non-Linux machine can't be server (ex: Windows/MAC can't sit 
    # and listen for bt cxns)
    if not can_listen_bluetooth():
        print("ERROR: cant host bluetooth listener on this platform")
        print("Bluetooth server mode only works on Linux / Raspberry Pi OS")
        return None

    import bluetooth
    server_sock = bluetooth.BluetoothSocket(bluetooth.RFCOMM)
    # Channel 1
    server_sock.bind(("", RFCOMM_CH))
    # Listen for 1 connection at a time 
    server_sock.listen(1)
    print("Listening on RFCOMM channel", RFCOMM_CH, "waiting for connection...")
    # Create new dedicated client <-> server socket upon accept
    client_sock, address = server_sock.accept()
    server_sock.close()
    # Ensures any action that takes over 2 mins on socket throws err
    client_sock.settimeout(120)
    print("Connection from", address)
    # Gives cxn a moment to officially establish before action 
    # TODO: Make async based on cond. ?
    time.sleep(1)
    return client_sock

# -- Core Logic -- 
# Prepare payload to be sent over network
def encrypt_and_sign(payload_dict, sig_priv, sig_pub):
    # Freeze dict ordering before signing so hash/encryption is deterministic
    payload_bytes = stable_json_bytes(payload_dict)
    # IN HW2, WE MENTIONED SIGNING THE FULL PAYLOAD. HERE, WE ONLY SIGN A HASH
    # BECAUSE SIGNING THE FULL PAYLOAD TAKES WAY TOO LONG
    sig = pkcs1_15.new(sig_priv).sign(SHA256.new(payload_bytes))

    # Bundle payload + signature together before first encryption
    signed_msg = {"payload": payload_dict, "signature": b64(sig)}
    signed_bytes = json.dumps(signed_msg, sort_keys=True, separators=(',', ':')).encode()

    # IN HW2, WE MENTIONED SIGNING THE FULL PAYLOAD WITH SIG_PUB. HERE, WE USE SIG_PUB
    # TO ENCRYPT A SESSION KEY. THIS ENCRYPTED SESSION KEY IS WHAT ACTUALLY ENCRYPTS
    # THE PAYLOAD/SIGNATURE. SIGNING THE FULL PAYLOAD IS INFEASIBLE WITH RSA
    session_key = get_random_bytes(32)
    enc_session_key = PKCS1_OAEP.new(sig_pub).encrypt(session_key)
    inner_aes = AES.new(session_key, AES.MODE_CBC)
    inner_enc = inner_aes.encrypt(pad(signed_bytes, AES.block_size))

    # Pack server sig_pub encrypted session key/encrypted payload into inner layer
    inner_layer = json.dumps({
        "enc_key":    b64(enc_session_key),
        "iv":         b64(inner_aes.iv),
        "ciphertext": b64(inner_enc),
    }).encode()

    # Wrap inner layer with K_shared 
    outer_aes = AES.new(K_SHARED, AES.MODE_CBC)
    outer_enc = outer_aes.encrypt(pad(inner_layer, AES.block_size))

    return json.dumps({
        "iv":         b64(outer_aes.iv),
        "ciphertext": b64(outer_enc),
    }).encode()


# Reverse of encrypt_and_sign -> decrypt payload
def decrypt_message(data, sig_priv):
    # Strip outer K_shared layer
    outer = json.loads(data.decode())
    aes = AES.new(K_SHARED, AES.MODE_CBC, iv=b64d(outer["iv"]))
    inner_layer = unpad(aes.decrypt(b64d(outer["ciphertext"])), AES.block_size)

    # Use sig_priv to decrypt sig_pub encrypted session key, then decrypt payload
    inner = json.loads(inner_layer.decode())
    session_key = PKCS1_OAEP.new(sig_priv).decrypt(b64d(inner["enc_key"]))
    i_aes = AES.new(session_key, AES.MODE_CBC, iv=b64d(inner["iv"]))
    signed_bytes = unpad(i_aes.decrypt(b64d(inner["ciphertext"])), AES.block_size)

    # Return {payload, sig} dict (same input as encrypt_and_sign())
    return json.loads(signed_bytes.decode())


# Verify sig was produced by expected sender using their sig_pub
def verify_sig(payload_dict, sig_b64, sig_pub):
    payload_bytes = stable_json_bytes(payload_dict)
    pkcs1_15.new(sig_pub).verify(SHA256.new(payload_bytes), b64d(sig_b64))


# -- Core Client Functions --

# For loading file into the system and then sending it to a server
def upload_file(sock, sig_priv, sig_pub):

    # Would break the program if sent to another machine
    PROTECTED_FILES = [
        "client_private.pem",
        "client_public.pem",
        "server_public.pem",
        "server_private.pem",
        "filemap.txt",
        "sender.py",
        "receiver.py"
    ]

    # Retrieve file to be sent
    filename = input("Enter the absolute path of your file to upload: ").strip()
    if not os.path.exists(filename):
        print("\nFile not found:", filename)
        return
    elif os.path.basename(filename) in PROTECTED_FILES:
        print("Cannot send critical file.")
        return

    with open(filename, "rb") as f:
        plaintext = f.read()

    # Compute all file components:

    # H_plain = SHA-256 of plaintext, used for integrity checks on retrieval
    H_plain = sha256(plaintext)

    # fileID = H_plain - uniquely identifies this file by its contents + prevents collission 
    fileID = H_plain

    # C = plaintext encrypted via K_local - server can store but never read
    c1 = AES.new(K_LOCAL, AES.MODE_CBC)
    C_bytes = c1.encrypt(pad(plaintext, AES.block_size))
    C_raw = c1.iv + C_bytes

    # EH = H_plain encrypted via K_local - server can store but never read
    c2 = AES.new(K_LOCAL, AES.MODE_CBC)
    EH_bytes = c2.encrypt(pad(H_plain, AES.block_size))
    EH_raw = c2.iv + EH_bytes

    # H_cipher = SHA-256 of C - used by server for ciphertext integrity checks
    H_cipher = sha256(C_bytes)

    # N1 = random nonce to prevent replay attacks on STORE request
    N1 = get_random_bytes(16)

    store_payload = {
        "msg_type": "STORE",
        "fileID":   b64(fileID),
        "clientID": CLIENT_ID,
        "C":        b64(C_raw),
        "EH":       b64(EH_raw),
        "H_cipher": b64(H_cipher),
        "N1":       b64(N1)
    }

    # Send to server for storage
    send_all(sock, encrypt_and_sign(store_payload, sig_priv, sig_pub))
    # If 2 minutes goes by and no acknowledgement occurs, the connection is cut and the file is kept
    # on the client's machine after they are notified (sock.settimeout(120))
    print("STORE request sent, waiting for ACK...")

    # Wait for server ACK (acknowledgement) 
    ack_data = recv_all(sock)
    ack_msg = decrypt_message(ack_data, sig_priv)
    ack_payload, ack_sig = ack_msg["payload"], ack_msg["signature"]

    # Verify server sent the message using server's sig_pub -> ensure authenticity
    try:
        verify_sig(ack_payload, ack_sig, sig_pub)
        print("ACK signature verified!")
    except Exception as e:
        print("ACK signature INVALID, breaking connection:", e)
        return

    # Verify N1 (prevent replay)
    if ack_payload.get("N1") != b64(N1):
        print("N1 mismatch in ACK, possible replay attack, rejecting and breaking connection.")
        return
    else:
        print("ACK verified, N1 matches!")

    # Safe to delete local C, EH, H_cipher now that server has confirmed storage (Figure 3)
    os.remove(filename)
    print(filename, "deleted from local storage.")

    # Update local fileID hash map -> Will get rid of old entry + create new one in case of 
    # file name change OR content change, but not both
    filemap = load_filemap()
    # Remove old entry for this filename if it exists 
    old_key = None
    for k, v in filemap.items():
        if v.get("original_name") == filename:
            old_key = k
            break
    if old_key:
        del filemap[old_key]
    # Map fileID -> {H_plain, location, serverID, original_name} per protocol
    filemap[b64(fileID)] = {
        "H_plain":       b64(H_plain),
        "location":      "server",
        "server_id":     ack_payload.get("serverID", "unknown server"),
        "original_name": filename
    }
    # Re-add updated entry into filemap (or add for 1st time)
    save_filemap(filemap)
    print("Filemap updated!")
    print("\nUpload to server complete!")


# Send RETRIEVE request to server to get file they previously stored on there
def retrieve_file(sock, sig_priv, sig_pub):
    filemap = load_filemap()
    # Look up server address from local fileID hash map to see what files exist on there
    server_files = {}
    for file_id, entry in filemap.items():
        if entry.get("location") == "server":
            server_files[file_id] = entry

    if not server_files:
        print("No files tracked on server.")
        return

    # List all files owned by client stored on server
    print("\nFiles stored on server:\n")
    entries = list(server_files.items())
    for i, (file_id, details) in enumerate(entries):
        # Cut full path
        name = os.path.basename(details.get('original_name', 'unknown file'))
        print(f"  [{i}] {name}")
        # First 20 chars
        print(f"       FileID : {file_id[:20]}...")
        print()

    # Figure out what file client wants to get from server
    try:
        choice = int(input("Enter number to retrieve the corresponding file from the server: ").strip())
        fileID_b64, details = entries[choice]
    except (ValueError, IndexError):
        print("Invalid choice.")
        return

    # Grab H_plain from local fileID hash map - used to verify file integrity on return
    H_plain_stored = b64d(details["H_plain"])
    original_name = details.get("original_name", "retrieved_file")
    # N2 = fresh nonce bundled with retrieval request to prevent replay attacks (Figure 4)
    N2 = get_random_bytes(16)

    retrieve_payload = {
        "msg_type": "RETRIEVE",
        "fileID":   fileID_b64,
        "clientID": CLIENT_ID,
        "N2":       b64(N2)
    }

    # Send to server
    send_all(sock, encrypt_and_sign(retrieve_payload, sig_priv, sig_pub))
    # If 2 minutes goes by and no acknowledgement occurs, the connection is cut and the file is kept
    # on the client's machine after they are notified (sock.settimeout(120))
    print("RETRIEVE request sent, waiting for file...")

    # Receive server's response should contain {C, EH, H_cipher, N2}
    file_data = recv_all(sock)
    file_msg = decrypt_message(file_data, sig_priv)
    file_payload, file_sig = file_msg["payload"], file_msg["signature"]

    # Verify server's signature using server's sig_pub
    try:
        verify_sig(file_payload, file_sig, sig_pub)
        print("Server signature verified!")
    except Exception as e:
        print("Server signature INVALID, breaking connection:", e)
        return

    # Tell the user if the file was corrupted or had an issue in transit
    if file_payload.get("msg_type") == "ERROR":
        print("Server reported error:", file_payload.get('status'))
        return

    # Verify N2 (prevent replay)
    if file_payload.get("N2") != b64(N2):
        print("N2 mismatch, possible replay attack, rejecting message.")
        return
    else:
        print("N2 verified")

    # Decrypt C via K_local to recover original plaintext
    try:
        C_raw = b64d(file_payload["C"])
        c_iv, C_enc = C_raw[:AES.block_size], C_raw[AES.block_size:]
        dec_aes = AES.new(K_LOCAL, AES.MODE_CBC, iv=c_iv)
        recovered_plaintext = unpad(dec_aes.decrypt(C_enc), AES.block_size)
        print("Successful decryption!")
    except Exception as e:
        print("Decryption of C failed:", e)
        return

    # Hash recovered plaintext and compare to H_plain in local fileID hash map
    if sha256(recovered_plaintext) != H_plain_stored:
        print("Integrity check FAILED. File corrupted.")
        return

    # Decrypt EH via K_local and compare
    try:
        EH_raw = b64d(file_payload["EH"])
        eh_iv, EH_enc = EH_raw[:AES.block_size], EH_raw[AES.block_size:]
        eh_aes = AES.new(K_LOCAL, AES.MODE_CBC, iv=eh_iv)
        EH_plain = unpad(eh_aes.decrypt(EH_enc), AES.block_size)
        if EH_plain != H_plain_stored:
            print("EH integrity check FAILED. File corrupted.")
            return
    except Exception as e:
        print("Integrity check FAILED. File corrupted.")
        return

    print("Integrity verified!")

    # Avoid overwriting existing local file with same name
    store_name = original_name if not os.path.exists(original_name) else "retrieved_" + original_name
    with open(store_name, "wb") as f:
        f.write(recovered_plaintext)
    print("File saved as", store_name)

    # Send CONFIRMED {fileID, clientID, N2, N3, "CONFIRMED"}
    # Server will only delete its copy after receiving this confirmation
    N3 = get_random_bytes(16)
    confirm_payload = {
        "msg_type": "CONFIRMED",
        "fileID":   fileID_b64,
        "clientID": CLIENT_ID,
        "N2":       b64(N2),
        "N3":       b64(N3),
        "status":   "CONFIRMED"
    }
    time.sleep(1)
    # Sign with sig_priv, seal with server's sig_pub, wrap with K_shared 
    send_all(sock, encrypt_and_sign(confirm_payload, sig_priv, sig_pub))
    print("CONFIRMED sent to server")

    # Update local fileID hash map to reflect file is back on client
    filemap[fileID_b64]["location"] = "local"
    filemap[fileID_b64]["original_name"] = store_name
    filemap[fileID_b64]["server_id"] = "None"
    save_filemap(filemap)
    print("Filemap updated, file marked as local!")
    print("Retrieval complete!")


# -- Core Server Functions --

# Validate incoming STORE request from client and send ACK if checks pass
def handle_store(sock, payload, sig, sig_pub, sig_priv):
    # Verify client's sig using client's sig_pub (retrieved via clientID per protocol)
    try:
        verify_sig(payload, sig, sig_pub)
        print("Client signature verified!")
    except Exception as e:
        print("Signature verification FAILED. Closing connection.", e)
        return False

    fileID, clientID, N1 = payload["fileID"], payload["clientID"], payload["N1"]

    # Check N1 against event tracker reject if seen before (replay attack prevention)
    if N1 in used_nonces:
        print("Replay attack detected, N1 already seen. Rejecting.")
        return False
    used_nonces.add(N1)

    C_raw = b64d(payload["C"])
    EH_raw = b64d(payload["EH"])
    H_cipher = b64d(payload["H_cipher"])

    # Verify H_cipher = SHA-256(C) to confirm file wasn't corrupted in transit
    bare_ct = C_raw[AES.block_size:]
    if sha256(bare_ct) != H_cipher:
        print("Integrity check FAILED, H_cipher mismatch, rejecting.")
        return False
    print("Integrity check passed!")

    # Store {fileID, C, EH, H_cipher}.
    # FileID (H(plain)) is plaintext lookup key, C/EH unreadable (K_local encryption by client)
    try:
        server_store_file_id = store_to_server(fileID, clientID, C_raw, EH_raw, H_cipher)
    except Exception as e:
        print("File store failed:", e)
        return False

    # Add to file storage index so future retrieval requests can locate this file
    # This dict is re-populated with all stored files at server start 
    storage[fileID] = {"clientID": clientID, "server_store_file_id": server_store_file_id}
    print("File saved to server!")
    # Record in event tracker: timestamp, event type, serverID, clientID, N1 
    log_event("FILE_STORED", clientID, N1)

    # Send ACK so client knows their file is successully saved and can be deleted
    ack = {
        "msg_type": "ACK",
        "fileID":   fileID,
        "serverID": SERVER_ID,
        "N1":       N1,
        "status":   "CONFIRMED"
    }
    send_all(sock, encrypt_and_sign(ack, sig_priv, sig_pub))
    print("ACK sent to client.")
    return False


# Validate request to retrieve file and delete on CONFIRMED
def handle_retrieve(sock, payload, sig, sig_pub, sig_priv):
    # Verify client's signature using client's sig_pub
    try:
        verify_sig(payload, sig, sig_pub)
        print("Retrieval request signature verified!")
    except Exception as e:
        print("Retrieval signature FAILED:", e)
        return False

    fileID, clientID, N2 = payload["fileID"], payload["clientID"], payload["N2"]

    # Check N1 against event tracker reject if seen before (replay attack prevention)
    if N2 in used_nonces:
        print("Replay attack detected, N2 already seen. Rejecting.")
        return False
    used_nonces.add(N2)

    if fileID not in storage:
        print("File not found in storage.")
        return False

    # Verify requesting clientID matches clientID originally associated with this file
    # Prevents unauthorized retrieval of files belonging to other clients 
    index_entry = storage[fileID]
    if index_entry["clientID"] != clientID:
        print("Unauthorized retrieval, clientID doesnt match stored owner ID.")
        return False
    print("Credentials verified, requester owns this file!")

    # Find file stored on server's system
    server_store_file_id = index_entry["server_store_file_id"]
    try:
        C_raw, EH_raw, H_cipher = read_from_server(server_store_file_id)
    except Exception as e:
        print("File lookup failed:", e)
        return False

    # Recompute SHA-256(C) and compare to ensure file hasn't been changed on server
    bare_ct = C_raw[AES.block_size:]
    if sha256(bare_ct) != H_cipher:
        print("Integrity check FAILED, file corrupted on server.")
        err = {"msg_type": "ERROR", "fileID": fileID,
               "serverID": SERVER_ID, "N2": N2, "status": "CORRUPTED"}
        send_all(sock, encrypt_and_sign(err, sig_priv, sig_pub))
        return False
    else:
        print("Integrity check passed!")

    log_event("RETRIEVAL_REQUEST", clientID, N2)
    file_response = {
        "msg_type": "FILE",
        "fileID":   fileID,
        "serverID": SERVER_ID,
        "C":        b64(C_raw),
        "EH":       b64(EH_raw),
        "H_cipher": b64(H_cipher),
        "N2":       N2
    }
    # Send copy of file + its properties back to client
    send_all(sock, encrypt_and_sign(file_response, sig_priv, sig_pub))
    print("File sent to client, waiting for CONFIRMED confirmation from client...")
    log_event("FILE_SENT", clientID, N2)

    # Wait for client CONFIRMED message before deleting 
    print("Waiting for CONFIRMED message...")
    try:
        confirm_raw = recv_all(sock)
        print("Received CONFIRMED message. TODO: Verify.")
    except Exception:
        print("Failed to receive CONFIRMED message:")
        return False

    # Unpack message
    try:
        confirm_msg = decrypt_message(confirm_raw, sig_priv)
        confirm_payload = confirm_msg["payload"]
        confirm_sig = confirm_msg["signature"]
    except Exception:
        print("Failed to decrypt CONFIRMED message.")
        return False

    # Verify client's signature on confirmation message
    try:
        verify_sig(confirm_payload, confirm_sig, sig_pub)
        print("CONFIRMED signature verified.")
    except Exception:
        print("CONFIRMED signature FAILED:")
        return False

    # Verify N2 in CONFIRMED matches N2 sent during file transmission 
    if confirm_payload.get("N2") != N2:
        print("N2 mismatch, possible replay attack, rejecting message.")
        return False

    # Verify N3 is fresh and not in event tracker - prevents replay of confirmation 
    N3 = confirm_payload.get("N3", None)
    if not N3:
        print("CONFIRMED missing N3")
        return False
    if N3 in used_nonces:
        print("N3 already seen, possible replay. Rejecting")
        return False
    used_nonces.add(N3)

    # Delete file on server if all checks above pass
    if confirm_payload.get("status") == "CONFIRMED":
        # Phyical and in-memory storage deletion
        del_files_from_server(server_store_file_id)
        del storage[fileID]
        print("File deleted from server after valid CONFIRMATION.")
        log_event("FILE_DELETED", clientID, N3, {"N2": N2})
        return True
    else:
        print("Unexpected confirmation status:", confirm_payload.get('status'))
        return False


# Core server functionality called by run_server_mode()
def handle_connection(sock, sig_priv, sig_pub):
    try:
        while True:
            # Infinitely loop, waiting for data until ctrl + c is entered by user or an error occurs
            try:
                data = recv_all(sock)
            except (ConnectionError, OSError):
                print("Disconnected.")
                break
            if not data:
                break

            # Process incoming message, decrypting it. Signature verification
            # occurs in handle_store()/handle_receive()
            try:
                signed_msg = decrypt_message(data, sig_priv)
                payload = signed_msg["payload"]
                sig = signed_msg["signature"]
            except Exception as e:
                print("Decryption failed:", e)
                continue

            msg_type = payload.get("msg_type", "")
            print("\nReceived msg_type:", msg_type)

            # Route to correct handler based on incoming message type from client (either store or receive...)
            if msg_type == "STORE":
                handle_store(sock, payload, sig, sig_pub, sig_priv)
            elif msg_type == "RETRIEVE":
                # Fixes weird connection timing issue. TODO: Find more consistent way to do this (no booleans/static timeouts)
                done = handle_retrieve(sock, payload, sig, sig_pub, sig_priv)
                if done:
                    print("Retrieval complete, closing connection.")
                    break

    except Exception as e:
        print("Connection error:", e)
    finally:
        sock.close()
        print("Connection closed.")
        # Show full event tracker upon exit (unencrypted)
        print("Event log:\n", json.dumps(event_log, indent=2))


# --- Menu functions --
# Print all files currently tracked in local fileID dict for client with their location and fileID
def list_files():
    filemap = load_filemap()
    if not filemap:
        print("\nNo files tracked on this machine.")
        return
    print()
    # Loop through all client owned files (whether local or on server2)
    for i, (file_id, details) in enumerate(filemap.items()):
        name = os.path.basename(details.get('original_name', '?'))
        location = details.get('location', '?')
        print(f"  [{i}] {name}")
        print(f"       Location : {location}")
        print(f"       FileID   : {file_id[:22]}...")
        print()


# Client mode - menu-driven
def run_client_mode(sig_priv, sig_pub):
    target = input(f"\nEnter server Bluetooth MAC [{PI_MAC}]: ").strip()

    while True:
        print("\nClient Menu:")
        print("  1. Upload / Send file to server")
        print("  2. Retrieve file from server")
        print("  3. List tracked files")
        print("  b. Back to role selection")
        print("  q. Quit")
        choice = input("Select option: ").strip().lower()

        if choice == "3":
            list_files()
        elif choice == "b":
            return True
        elif choice == "q":
            return False
        elif choice not in ("1", "2"):
            print("Invalid option.")
        else:
            # Open a new connection using MAC (will be used to either upload/send or retreive)
            try:
                sock = connect_to_server(target)
            except Exception as e:
                print("Could not connect to server:", e)
                continue

            try:
                if choice == "1":
                    upload_file(sock, sig_priv, sig_pub)
                elif choice == "2":
                    retrieve_file(sock, sig_priv, sig_pub)
            finally:
                try:
                    sock.close()
                except Exception:
                    pass


# Server mode - Listen for client connections
def run_server_mode(sig_priv, sig_pub):

    # Can only run server mode on Linux or Pi OS, not Windows or MAC (can't reliably listen for bluetooth connection)
    if not can_listen_bluetooth():
        print("Server mode not available on this platform. Please run on a Linux machine or Raspberry Pi")
        return True

    # Retrieve all files stored on server
    load_storage_index()
    print("\nEnter Ctrl+C to stop listening and go back to role selection")

    try:
        while True:
            try:
                sock = listen_for_client()
                if sock is None:
                    break
            except KeyboardInterrupt:
                print("\nCtrl+C received, going back to role selection...")
                return True
            except Exception as e:
                print("Failed to accept connection:", e)
                continue
            
            # Handles all core server functionality once connected
            handle_connection(sock, sig_priv, sig_pub)

    except KeyboardInterrupt:
        print("\nCtrl+C received, going back to role selection...")
        return True

    return True


# Entry point - load sig_priv and peer's sig_pub, prompt for client or server role
def main():

    try:
        sender_priv = RSA.import_key(open("client_private.pem").read())
        receiver_pub  = RSA.import_key(open("server_public.pem").read())
    except FileNotFoundError as e:
        print("Key file missing:", e)
        return

    while True:
        print("\n" + "=" * 50)
        print("   Select node role:")
        print("   1. CLIENT - Connect to server and upload/retrieve your files")
        if can_listen_bluetooth():
            print("   2. SERVER - Listen for incoming connections - host other people's files and send them back when requested")
        else:
            print("   2. SERVER - [NOT AVAILABLE on this platform]")
            print("              Bluetooth listening requires Linux / Raspberry Pi OS")
        print("   q. Quit")
        print("=" * 50)

        role_choice = input("Select role [1/2/q]: ").strip().lower()

        if role_choice == "1":
            keep_running = run_client_mode(sender_priv, receiver_pub)
            if not keep_running:
                break
        elif role_choice == "2":
            keep_running = run_server_mode(sender_priv, receiver_pub)
            if not keep_running:
                break
        elif role_choice == "q":
            print("Goodbye.")
            break
        else:
            print("Invalid selection, please enter 1, 2, or q.")


if __name__ == "__main__":
    main()