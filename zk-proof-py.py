#!/usr/bin/env python3
"""Zero-knowledge proof — Schnorr identification protocol."""
import sys,random,hashlib

# Small safe prime for demo
P=2267;Q=1133;G=4  # G has order Q in Z_P*

def prove(secret,p=P,q=Q,g=G,seed=None):
    rng=random.Random(seed) if seed else random.SystemRandom()
    y=pow(g,secret,p)  # public key
    # Commitment
    r=rng.randint(1,q-1);t=pow(g,r,p)
    # Challenge (Fiat-Shamir heuristic)
    c=int(hashlib.sha256(f"{t}{y}".encode()).hexdigest(),16)%q
    # Response
    s=(r+c*secret)%q
    return y,t,s

def verify(y,t,s,p=P,q=Q,g=G):
    c=int(hashlib.sha256(f"{t}{y}".encode()).hexdigest(),16)%q
    lhs=pow(g,s,p)
    rhs=(t*pow(y,c,p))%p
    return lhs==rhs

def main():
    if len(sys.argv)>1 and sys.argv[1]=="--test":
        secret=42
        y,t,s=prove(secret,seed=42)
        assert verify(y,t,s),"Valid proof rejected!"
        # Wrong secret can't forge
        y2,t2,s2=prove(99,seed=43)
        # Verify with wrong public key
        assert not verify(y,t2,s2),"Forgery accepted!"
        # Multiple proofs work
        for _ in range(5):
            y3,t3,s3=prove(secret)
            assert verify(y3,t3,s3)
        print("All tests passed!")
    else:
        secret=1337;y,t,s=prove(secret)
        print(f"Public key: {y}")
        print(f"Proof valid: {verify(y,t,s)}")
if __name__=="__main__":main()
