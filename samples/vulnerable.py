import os, hashlib, pickle
API_KEY = "demo-not-a-real-key-123"

def get_user(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")

def show(filename):
    os.system("cat " + filename)

def load(blob):
    return pickle.loads(blob)

def hash_pw(password):
    return hashlib.md5(password.encode()).hexdigest()
