from scapy.all import sniff

print("Starting sniff...")

sniff(prn=lambda x: print("PACKET"), store=False)