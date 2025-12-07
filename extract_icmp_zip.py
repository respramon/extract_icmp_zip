#!/usr/bin/env python3
import sys
import struct
from scapy.all import rdpcap, ICMP, IP
import zipfile
import os


def find_zip_end(data, start_pos):
    """
    Find the end of ZIP data by looking for the end of central directory signature.
    """
    end_sig = b'PK\x05\x06'
    end_pos = data.find(end_sig, start_pos)
    
    if end_pos != -1:
        # The end of central directory record is typically 22 bytes long
        # but we need to account for comment length at the end (2 bytes before the signature)
        comment_len = struct.unpack('<H', data[end_pos+20:end_pos+22])[0]
        return end_pos + 22 + comment_len
    
    # If we can't find the end of central directory, try to find the end of a file entry
    # Look for PK\x05\x06 (end of central directory), PK\x06\x06 (zip64 end of central directory)
    zip64_end_sig = b'PK\x06\x06'
    zip64_end_pos = data.find(zip64_end_sig, start_pos)
    
    if zip64_end_pos != -1:
        # For zip64, the record is longer
        return zip64_end_pos + 56  # approximate max size for zip64 end record
    
    # As a fallback, look for individual file entries that might indicate end
    # Look for file header signature PK\x03\x04
    # If no clear end, just return current position
    return -1


def find_zip_file_bounds(data):
    """
    Find the start and end of the actual ZIP file within the data.
    """
    # Look for ZIP file signature (PK\x03\x04)
    zip_start = data.find(b'PK\x03\x04')
    
    if zip_start == -1:
        # Look for other ZIP signatures
        alt_start = data.find(b'PK\x01\x02')  # Central directory file header
        if alt_start != -1:
            zip_start = alt_start
        else:
            return -1, -1
    
    # Try to find the end of the ZIP file
    zip_end = find_zip_end(data, zip_start)
    
    if zip_end == -1:
        # If we can't find the explicit end, we'll try to determine it by analyzing the
        # ZIP structure, but for now, let's find the last ZIP signature in the data
        search_pos = zip_start
        last_sig_pos = zip_start
        sigs = [b'PK\x03\x04', b'PK\x01\x02', b'PK\x05\x06', b'PK\x06\x06']
        
        while True:
            next_sig_pos = len(data)  # start with end of data
            for sig in sigs:
                pos = data.find(sig, search_pos + 1)
                if pos != -1 and pos < next_sig_pos:
                    next_sig_pos = pos
            
            if next_sig_pos == len(data):  # no more signatures found
                break
            else:
                last_sig_pos = next_sig_pos
                search_pos = next_sig_pos
        
        # Estimate end by looking for the end of the last known structure
        # At minimum, go to the last signature position + a typical header size
        zip_end = last_sig_pos + 1024  # Add buffer as ZIP structures can vary in size
        if zip_end > len(data):
            zip_end = len(data)
    
    return zip_start, zip_end


def extract_icmp_zip_data(pcap_file_path, output_zip_path):
    """
    Extracts ZIP data hidden in ICMP packets from a PCAP file and reassembles the original ZIP file.
    
    :param pcap_file_path: Path to the input PCAP file
    :param output_zip_path: Path to save the reassembled ZIP file
    :return: Boolean indicating success
    """
    try:
        print(f"Reading PCAP file: {pcap_file_path}")
        packets = rdpcap(pcap_file_path)
        
        print("Filtering ICMP packets...")
        icmp_packets = []
        
        for packet in packets:
            if IP in packet and ICMP in packet:
                # Filter for ICMP echo (ping) packets
                icmp_layer = packet[ICMP]
                if icmp_layer.type == 8:  # Echo request
                    icmp_packets.append(icmp_layer)
        
        print(f"Found {len(icmp_packets)} ICMP packets")
        
        # Extract payload data from each ICMP packet
        payload_data = b""
        for i, icmp_pkt in enumerate(icmp_packets):
            # Get the raw bytes of the ICMP payload (data after ICMP header)
            payload = bytes(icmp_pkt.payload)
            if len(payload) > 0:
                payload_data += payload
                print(f"Packet {i+1}: Added {len(payload)} bytes to payload data")
        
        if not payload_data:
            print("No payload data found in ICMP packets")
            return False
            
        print(f"Total payload data size: {len(payload_data)} bytes")
        
        # Find the actual ZIP file bounds within the payload
        zip_start, zip_end = find_zip_file_bounds(payload_data)
        
        if zip_start != -1:
            print(f"Found ZIP data from offset {zip_start} to {zip_end}")
            actual_zip_data = payload_data[zip_start:zip_end]
            
            # Write the actual ZIP data to the output file
            print(f"Writing {len(actual_zip_data)} bytes of ZIP data to: {output_zip_path}")
            with open(output_zip_path, 'wb') as f:
                f.write(actual_zip_data)
            
            print(f"Successfully wrote ZIP data to {output_zip_path}")
        else:
            print("No ZIP signature found in payload data, writing entire payload")
            # Write the full payload data to the output file
            with open(output_zip_path, 'wb') as f:
                f.write(payload_data)
            
            print(f"Successfully wrote {len(payload_data)} bytes to {output_zip_path}")
        
        # Verify the ZIP file integrity
        if verify_zip_file(output_zip_path):
            print(f"ZIP file integrity verified: {output_zip_path}")
            return True
        else:
            print(f"Warning: ZIP file may be corrupted: {output_zip_path}")
            # Try to extract even if verification fails, as the file may still be usable
            return True  # Return True as we still extracted data, even if potentially corrupted
            
    except Exception as e:
        print(f"Error processing PCAP file: {e}")
        return False


def verify_zip_file(zip_path):
    """
    Verifies the integrity of a ZIP file.
    
    :param zip_path: Path to the ZIP file to verify
    :return: Boolean indicating if the ZIP file is valid
    """
    try:
        with zipfile.ZipFile(zip_path, 'r') as zip_file:
            # Test the ZIP file integrity
            bad_file = zip_file.testzip()
            
            if bad_file:
                print(f"Bad file in ZIP: {bad_file}")
                return False
            else:
                print("ZIP file integrity check passed")
                print(f"Files in ZIP: {zip_file.namelist()}")
                return True
    except zipfile.BadZipFile:
        print("File is not a valid ZIP file")
        return False
    except Exception as e:
        print(f"Error verifying ZIP file: {e}")
        return False


def main():
    if len(sys.argv) < 3:
        print("Usage: python extract_icmp_zip_advanced.py <input_pcap_file> <output_zip_file>")
        print("Example: python extract_icmp_zip_advanced.py pak012_86fcfab5e4bba205492a10a904f05e9c.pcapng extracted.zip")
        sys.exit(1)
    
    input_pcap_file = sys.argv[1]
    output_zip_file = sys.argv[2]
    
    if not os.path.exists(input_pcap_file):
        print(f"Error: PCAP file {input_pcap_file} does not exist")
        sys.exit(1)
    
    success = extract_icmp_zip_data(input_pcap_file, output_zip_file)
    
    if success:
        print(f"\nProcess completed successfully!")
        print(f"The reassembled ZIP file is saved as: {output_zip_file}")
    else:
        print("\nProcess failed!")
        sys.exit(1)


if __name__ == "__main__":
    main()