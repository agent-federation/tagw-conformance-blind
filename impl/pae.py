"""DSSE PAE framing, ASCII decimal UTF-8 byte lengths."""
def pae(payload_type, payload):
    tb = payload_type.encode('utf-8')
    pb = payload.encode('utf-8')
    return b"DSSEv1 " + str(len(tb)).encode() + b" " + tb + b" " + \
           str(len(pb)).encode() + b" " + pb
