#!/usr/bin/env python3

import argparse
import os
import re
import sys
from argparse import RawTextHelpFormatter

from netaddr import AddrFormatError, IPNetwork, IPRange, IPAddress, IPSet

# Parse command line options
############################
description=r"""

 _   _      _         ____                      _ _     _       _             
| \ | | ___| |_      / ___|___  _ __  ___  ___ | (_) __| | __ _| |_ ___  _ __ 
|  \| |/ _ \ __|____| |   / _ \| '_ \/ __|/ _ \| | |/ _` |/ _` | __/ _ \| '__|
| |\  |  __/ ||_____| |__| (_) | | | \__ \ (_) | | | (_| | (_| | || (_) | |   
|_| \_|\___|\__|     \____\___/|_| |_|___/\___/|_|_|\__,_|\__,_|\__\___/|_|   
                                                                              
                      Merge and subtract IP lists

Manually consolidating, merging or subtracting huge, overlapping IP lists is a difficult task. This tool
provides those functions and processes files with IP ranges. In addition, the tool supports the following features:

* Resulting IP networks are merged in CIDR notation while duplicates are removed
* Accepts the following IP notations: 192.168.1.1/32 | 192.168.1.1 | 192.168.1.1-192.168.1.2

EXAMPLES
--------

Following examples are given for specific scenarios:

* Consolidating of duplicates and hosts in IP lists (e.g. one subnet already includes parts of a different given subnet )
  EXAMPLE: --fileIpAddresses <text_file_with_ip_addresses>

* Perform plausibility checks (e.g. the subnet size should not exceed /20)
  EXAMPLE: --fileIpAddresses <text_file_with_ip_addresses> --plausibilityChecks --subnetSize 20

* Return the IP address delta of two IP lists (e.g. ip_list_added - ip_list_already_scanned = delta)
  EXAMPLE: --fileIpAddresses <text_file_with_ip_addresses_unscanned> --fileIpSubtracts <text_file_with_ip_addresses_scanned>

* Exclude specific IP addresses from the IP list (e.g. should explicitely not be scanned)
  EXAMPLE: --fileIpAddresses <text_file_with_ip_addresses_main> --fileIpSubtracts <text_file_with_ip_addresses_exclude>

* Split given IP ranges in equally sized slices (e.g. 10 times 500 IP addresses)
  EXAMPLE: --fileIpAddresses <text_file_with_ip_addresses> --splitIpRangeInSlices 10
  
* Compare IP ranges by identifying matches of IP list A (fileIpAddresses) in IP list B (fileIpSubtracts)
  EXAMPLE: --fileIpAddresses <text_file_with_ip_addresses> --fileIpSubtracts <text_file_with_ip_addresses> --compareIpRanges

PARAMETER
---------

"""

parser = argparse.ArgumentParser(description=description, formatter_class=RawTextHelpFormatter)
parser.add_argument('-f', '--fileIpAddresses', help='text file with ip addresses per line (format: 192.168.0.1, 192.168.0.1/24, 192.168.0.1-192.168.0.10)', default='')
parser.add_argument('-s', '--fileIpSubtracts', help='(optional) text file with ip addresses per line to subtract from the fileIpAddresses', default=None)
parser.add_argument('-p', '--plausibilityChecks', action='store_true',
                    help='(optional) enable plausibility checks (e.g. subnet size; default threshold /22 if --subnetSize is not given). ')
parser.add_argument('-n', '--subnetSize', help='(optional) size of the network in CIDR (e.g. 24 for /24) for plausibility checks')
parser.add_argument('-t', '--splitIpRangeInSlices', help='(optional) split IP networks in equally sized slices (e.g. 10 times 500 IP addresses')
parser.add_argument('-c', '--compareIpRanges', action='store_true',
                    help='(optional) mode to compare the IP files by identifying matches from flag -f in flag -s. ')
args = parser.parse_args()

# Regexp definitions for parsing the ip address from a string representation
# source: https://www.regular-expressions.info/ip.html and modified to ip-ip
# regexp for case 192.168.0.1/24 | 192.168.0.1/8 | 192.168.0.1
REGEXP_IP = re.compile(r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:|/[0-9]{1,2})[ |]*$')
# regexp for case 192.168.1.1-192.168.1.255
REGEXP_IP_RANGE = re.compile(r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)( *)-( *|)(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(|.*)$',re.DOTALL)
REGEXP_IP_SEPARATE = re.compile(r'(.*)-(.*)',re.DOTALL)
# regexp used by the plausibility checks (captures the CIDR prefix, if any)
REGEXP_IP_SUBNET_CHECK = re.compile(r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:|/([0-9]{1,2}))[ |]*$')

# Normalize optional CLI arguments
##################################
def to_int(value, option):
    """
    Convert an optional numeric CLI argument to int with a clean error
    message instead of an uncaught ValueError traceback.
    """
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        sys.exit('[!] --%s expects an integer value, got: %r' % (option, value))

plausibilityChecksFlag = args.plausibilityChecks  # real bool via store_true
compareIpRangesFlag = args.compareIpRanges  # real bool via store_true

# check: an empty --fileIpSubtracts value would silently degrade to merge mode
if args.fileIpSubtracts == '':
    sys.exit('[!] --fileIpSubtracts, -s requires a file name.')

# check: subnetSize is an integer within the valid CIDR prefix range
subnetSizeOption = to_int(args.subnetSize, 'subnetSize') if args.subnetSize else None
if subnetSizeOption is not None and not 0 <= subnetSizeOption <= 32:
    sys.exit('[!] --subnetSize expects a value between 0 and 32, got: %d'
             % subnetSizeOption)

# warn: --subnetSize has no effect without --plausibilityChecks
if args.subnetSize and not plausibilityChecksFlag:
    print('[!] Note: --subnetSize has no effect without --plausibilityChecks, -p',
          file=sys.stderr)

if args.splitIpRangeInSlices:
    splitIpRangeInSlices = to_int(args.splitIpRangeInSlices, 'splitIpRangeInSlices')
    if splitIpRangeInSlices < 1:
        sys.exit('[!] --splitIpRangeInSlices expects a value >= 1, got: %d'
                 % splitIpRangeInSlices)
else:
    splitIpRangeInSlices = None

# check: parameter fileIpAddresses is a file
if args.fileIpAddresses:
  if not os.path.isfile(args.fileIpAddresses):
    sys.exit('[!] "' + args.fileIpAddresses + '" is not a valid file.')
  else:
    fileIpAddr = args.fileIpAddresses

# check: parameter fileIpAddresses is mandatory
else:
  print('[!] No "--fileIpAddresses, -f" parameter was provided')
  parser.print_help()
  sys.exit(1)

# check: parameter fileIpSubtracts is a file (validated independently of -f)
if args.fileIpSubtracts:
  if not os.path.isfile(args.fileIpSubtracts):
    sys.exit('[!] "' + args.fileIpSubtracts + '" is not a valid file.')
  else:
    fileIpSub = args.fileIpSubtracts
elif compareIpRangesFlag:
  sys.exit('[!] --compareIpRanges, -c requires "--fileIpSubtracts, -s" '
           '(the IP list to compare against).')

# Merge IP ranges so that no duplicates are existing anymore
############################################################
def mergeIpRanges( fileIpAddr ):
    """
    @type  fileIpAddr:	Filename
    @param fileIpAddr:	File with IP addresses
    @rtype:		IPSet()
    @return:		List of merged IP ranges
    """
    ip_list = readIpFile ( fileIpAddr )
    ip_list_merge = list(ip_list.iter_cidrs())
    return ip_list_merge

# Helper function: Read IP addresses from a file (one IP per line)
####################################################################
def readIpFile ( ipFile ):
    """ 
    @type  ipFile:  	Filename
    @param ipFile:  	File with IP addresses
    @rtype:             IPSet()
    @return:            List of IP ranges
    """
    # init return value
    ip_list = IPSet()

    # iterate over each line in the IP address file
    with open( ipFile, encoding='utf-8' ) as f:
        for line_no, line in enumerate(f, start=1):
            # update the list with fetched ip objects
            ip_list.update(getValidIpObject( line.strip(), ipFile, line_no ))
    return ip_list

# Get valid IP based on string patterns
# Format: CIDR (192.168.0.1/24) + Ranges (192.168.1.1-192.168.1.255)
####################################################################
def getValidIpObject( line_with_ip, ipFile, line_no ):
    """ 
    @type  line_with_ip: String
    @param line_with_ip: IP address(es) as a String (e.g. 192.168.0.1-192.168.0.2)
    @type  ipFile:       String
    @param ipFile:       Filename the line was read from (for error messages)
    @type  line_no:      Integer
    @param line_no:      Line number in the file (for error messages)
    @rtype:              IPSet()
    @return:             List of IP ranges
    """
    # temporary IPSet for IP objects like IP ranges
    valid_ip_list = IPSet()

    # Check: normal ip (192.168.1.1/24, 192.168.1.1)
    try:
        if REGEXP_IP.match ( line_with_ip ):
            valid_ip_list.add(IPNetwork(line_with_ip))
        # Check: ip range (192.168.1.1-192.168.1.2)
        elif REGEXP_IP_RANGE.match( line_with_ip ):
            # returns a dict
            ips = REGEXP_IP_SEPARATE.findall(line_with_ip)
            ip1 = ips[0][0]
            ip2 = ips[0][1]
            # cleanup empty characters
            ip1 = ip1.replace(' ','')
            ip2 = ip2.replace(' ','')
            # append the ip range
            iprange = IPRange(ip1, ip2)
            for ipnetwork in iprange.cidrs():
                valid_ip_list.add(ipnetwork)
        else:
            sys.exit('[!] %s, line %d: not a valid IP address: "%s"'
                     % (ipFile, line_no, line_with_ip))
    except AddrFormatError as e:
        # the regex accepts e.g. /33 or inverted ranges (start > end) which
        # netaddr rejects - report a clean error instead of a traceback
        sys.exit('[!] %s, line %d: invalid IP address or range "%s": %s'
                 % (ipFile, line_no, line_with_ip, e))
    return valid_ip_list

# Plausibility checks
#####################
def checkIpOnPlausibility( ip ):
    """ 
    @type  ip:      String
    @param ip:      IP address or IP network (e.g. 192.168.0.1/24)
    @rtype:         Boolean
    @return:        If the IP passed the plausibility checks (passed, not passed) 
    """
    # default threshold if no --subnetSize was given
    if subnetSizeOption is not None:
        subnetSize = subnetSizeOption
    else:
        subnetSize = 22

    subnetRegexGroup = REGEXP_IP_SUBNET_CHECK.findall( str(ip) )
    # a plain IP address (without prefix) has no match group -> treat as /32
    prefix = subnetRegexGroup[0] if subnetRegexGroup and subnetRegexGroup[0] != '' else '32'
    # the subnet size must not exceed the given/default threshold
    # (e.g. with -n 20 a /20 passes, a /19 is too large and fails)
    if int(prefix) >= subnetSize:
        return True
    else:
        print("[!] IP did not pass the checks for subnet size (>=%s): %s" % (subnetSize, ip),
              file=sys.stderr)
        return False

# Subtract IP ranges for delta between IP network A and B
#########################################################
def subtractIpRanges( fileIpAddr, fileIpSub ):
    """
    @type  fileIpAddr:  String
    @param fileIpAddr:  Filename of a file with IP addresses
    @type  fileIpSub:   String
    @param fileIpSub:   Filename of a file with IP addresses
    @rtype:             IPSet()
    @return:            List of IP ranges
    """
    # parse the files for IP addresses
    ip_list_unscanned = readIpFile ( fileIpAddr )
    ip_list_scanned = readIpFile ( fileIpSub )
    # Subtract the ip lists
    ip_list_toscan = ip_list_unscanned - ip_list_scanned
    return list(ip_list_toscan.iter_cidrs())

# Compare IP ranges 
#########################################################
def compareIpRanges( fileIpA, fileIpB ):
    """ 
    @type  fileIpA:  	String
    @param fileIpA:  	Filename of a file with IP addresses
    @type  fileIpB:   	String
    @param fileIpB:   	Filename of a file with IP addresses
    @rtype:             IPSet()
    @return:            List of IP ranges
    """
    # parse the files for IP addresses
    ip_list_A = readIpFile ( fileIpA )
    ip_list_B = readIpFile ( fileIpB )	
    # Identify matches of list A in list B.
    intersection = ip_list_A & ip_list_B
    compare_result = list(intersection.iter_cidrs())
    return compare_result

# Split IP ranges into slices each of the same size
#####################################################
def splitIpRanges( numberOfSlices, ip_list ):
    """ 
    @type  numberOfSlices: String
    @param numberOfSlices: The number of resulting slices of IP ranges
    @type  ip_list:   	   IPSet()
    @param ip_list:        List of IP Networks
    @rtype:                None
    @return:               None
    """
    # number of all IP addresses
    totalCount = 0
    for ip_range in ip_list:
        totalCount = totalCount + ip_range.size
    print("[*] Totalcount:\t", totalCount)

    # slice in equal parts
    slice_size = int(totalCount/int(numberOfSlices))
    print("[*] Slice size:\t", slice_size)

    # warn: more slices requested than addresses available
    if slice_size == 0:
        print('[!] --splitIpRangeInSlices %d requested, but the IP list only '
              'contains %d addresses -> returning a single bucket.'
              % (numberOfSlices, totalCount), file=sys.stderr)

    # iterate over the CIDR blocks and fill the buckets on network boundaries
    buffer_size = 0
    bucket = IPSet()
    list_of_slices = []

    for cidr in ip_list:
        # first and last address of the not-yet-consumed part of this CIDR
        # block (netaddr 1.x returns broadcast = None for /31 and /32)
        first = int(cidr.network)
        last = int(cidr.network) + cidr.size - 1
        while first <= last:
            # check: slice is full -> save this slice and reset
            # (only if slices are non-degenerate, i.e. slice_size > 0)
            if slice_size > 0 and buffer_size == slice_size:
                list_of_slices.append(bucket)
                bucket = IPSet()
                buffer_size = 0
            space = slice_size - buffer_size
            remaining_size = last - first + 1
            # alignment of the next network address (largest power of two
            # that divides "first"); chunks must not cross this boundary
            alignment = 1 << 32 if first == 0 else (first & -first)
            # take the largest power-of-two chunk that fits into the
            # remaining bucket space and the remaining CIDR block
            chunk_size = 1
            while (chunk_size * 2 <= space and chunk_size * 2 <= remaining_size
                   and chunk_size * 2 <= alignment):
                chunk_size = chunk_size * 2
            chunk = IPNetwork('%s/%d' % (IPAddress(first), 32 - chunk_size.bit_length() + 1))
            bucket.add(chunk)
            buffer_size = buffer_size + chunk_size
            first = first + chunk_size

    # check: save the last slice (e.g. bucket not completely full)
    if buffer_size != 0:
        list_of_slices.append(bucket)
                 
    # print all ip ranges
    for bucket_id in range(0,len(list_of_slices)):
        # init
        bucket = list_of_slices[bucket_id]

        print("\n\n[*] Bucket # ", bucket_id, " - bucket size ", bucket.size)
        for cidr in bucket.iter_cidrs():
            print(cidr)

            

# Main
######

# Shared output path: plausibility checks, optional splitting, result printing
def processResultList( ip_list ):
    # Check plausibility
    if plausibilityChecksFlag:
      for ip in ip_list:
        if not ( checkIpOnPlausibility( '%s' % ip )):
          sys.exit('[*] IP list did not pass the plausibility checks ...')

    if splitIpRangeInSlices:
      splitIpRanges( splitIpRangeInSlices, ip_list )
    else:
      # Print result list
      for ip in ip_list:
          print('%s' % ip)
    sys.exit(0)

# Case: Compare IP ranges in file2 from file1
if compareIpRangesFlag:
  processResultList( compareIpRanges(fileIpAddr, fileIpSub) )

# Case: Substracting IP ranges in file2 from file1
elif args.fileIpSubtracts:
  processResultList( subtractIpRanges(fileIpAddr, fileIpSub) )

# Case: Only Merging IP ranges
else:
  processResultList( mergeIpRanges(fileIpAddr) )
