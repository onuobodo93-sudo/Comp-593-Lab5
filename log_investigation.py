"""
Description:
 Generates various reports from a gateway log file.

Usage:
 python log_investigation.py log_path

Parameters:
 log_path = Path of the gateway log file
"""
import log_analysis_lib
import pandas as pd

# Get the log file path from the command line
# Because this is outside of any function, log_path is a global variable
log_path = log_analysis_lib.get_file_path_from_cmd_line()

def main():
    # Determine how much traffic is on each port
    port_traffic = tally_port_traffic()

    # Per step 9, generate reports for ports that have 100 or more records
    for port, count in port_traffic.items():
        if count >= 100:
            generate_port_traffic_report(port)

    # Generate report of invalid user login attempts
    generate_invalid_user_report()

    # Generate log of records from source IP 220.195.35.40
    generate_source_ip_log('220.195.35.40')

def tally_port_traffic():
    """Produces a dictionary of destination port numbers (key) that appear in a 
    specified log file and a count of how many times they appear (value)

    Returns:
        dict: Dictionary of destination port number counts
    """
    # TODO: Complete function body per step 7

    # Explicitly pull index 1 (captured data) from the returned tuple
    dpt_logs = log_analysis_lib.filter_log_by_regex(log_path, r'DPT=(\d+)')[1]
    dpt_tally = {}
    for dpt in dpt_logs:
        port = dpt[0]
        dpt_tally[port] = dpt_tally.get(port, 0) + 1

    return dpt_tally

def generate_port_traffic_report(port_number):
    """Produces a CSV report of all network traffic in a log file for a specified 
    destination port number.

    Args:
        port_number (str or int): Destination port number
    """
    # TODO: Complete function body per step 8
    # Get data from records that contain the specified destination port

    # Explicitly pull index 1 (captured data) from the returned tuple
    # Removed trailing trailing space to maximize capture stability
    pattern = rf'^([A-Z][a-z]{{2}}\s+\d+)\s+(\d{{2}}:\d{{2}}:\d{{2}}).*SRC=(.*?)\s+DST=(.*?)\s+.*SPT=(\d+)\s+DPT=({port_number})\b'
    data = log_analysis_lib.filter_log_by_regex(log_path, pattern)[1]

    # Generate the CSV report only if matching columns exist to avoid DataFrame crashing
    if len(data) > 0:
        df = pd.DataFrame(data)
        csv_filename = f"destination_port_{port_number}_report.csv"
        headings = ('Date', 'Time', 'Source IP Address', 'Destination IP Address', 'Source Port', 'Destination Port')
        df.to_csv(csv_filename, index=False, header=headings)
    return

def generate_invalid_user_report():
    """Produces a CSV report of all network traffic in a log file that show
    an attempt to login as an invalid user.
    """
    # TODO: Complete function body per step 10
    # Get data from records that show attempted invalid user login
    
    # Explicitly pull index 1 (captured data) from the returned tuple
    # Flexible multi-space match patterns ensure clean tracking parameters
    pattern = r'^([A-Z][a-z]{{2}}\s+\d+)\s+(\d{{2}}:\d{{2}}:\d{{2}}).*Invalid user (.*?)\s+from\s+(.*)$'
    invalid_user_data = log_analysis_lib.filter_log_by_regex(log_path, pattern)[1]

    # Generate the CSV report only if records exist
    if len(invalid_user_data) > 0:
        df = pd.DataFrame(invalid_user_data)
        csv_filename = "invalid_users.csv"
        headings = ('Date', 'Time', 'Username', 'IP Address')
        df.to_csv(csv_filename, index=False, header=headings)
    return

def generate_source_ip_log(ip_address):
    """Produces a plain text .log file containing all records from a source log
    file that contain a specified source IP address.

    Args:
        ip_address (str): Source IP address
    """
    # TODO: Complete function body per step 11
    # Get all records that have the specified source IP address
    
    # Explicitly pull index 0 (raw textual matching rows) from the library tuple
    escaped_ip = ip_address.replace('.', r'\.')
    pattern = rf'SRC={escaped_ip}\b'
    raw_lines = log_analysis_lib.filter_log_by_regex(log_path, pattern)[0]

    # Save all records to a plain text .log file
    clean_ip = ip_address.replace('.', '_')
    log_filename = f"source_ip_{clean_ip}.log"

    with open(log_filename, 'w', encoding='utf-8') as log_file:
        for record in raw_lines:
            log_file.write(record + '\n')
    return

if __name__ == '__main__':
    main()
