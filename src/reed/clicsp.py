import os
from reed.csp.store import CSPStore


def test_csp_store():
    store = CSPStore("test_reed_csp.db")

    hC = "demo_hash"
    remainder = b"fake_remainder"
    gathered_enc = b"fake_gathered_enc"
    rhC = os.urandom(32)

    print("=== Step 1: store object ===")
    store.put_object(hC, remainder, gathered_enc, rhC)

    obj = store.get_object(hC)
    print("Loaded:", obj is not None)

    if obj is not None:
        rem, g_enc, rhc_loaded, version = obj
        print("Remainder correct:", rem == remainder)
        print("Gathered correct:", g_enc == gathered_enc)
        print("rhC correct:", rhc_loaded == rhC)
        print("Version:", version)

    print("\n=== Step 2: update rhC ===")
    new_rhC = store.update_rhC(hC)
    obj2 = store.get_object(hC)

    if obj2 is not None:
        rem2, g_enc2, rhc2, version2 = obj2
        print("rhC changed:", rhc2 != rhC)
        print("rhC matches new:", rhc2 == new_rhC)
        print("Version after update:", version2)

    print("\n=== Step 3: replace gathered ===")
    new_gathered = b"new_fake_gathered_enc"
    store.replace_gathered(hC, new_gathered)

    obj3 = store.get_object(hC)
    if obj3 is not None:
        rem3, g_enc3, rhc3, version3 = obj3
        print("Gathered replaced:", g_enc3 == new_gathered)


if __name__ == "__main__":
    test_csp_store()