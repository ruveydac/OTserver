export const importSources = [
  {
    label: 'OTserver Otter',
    value: 'otserver-otter',
    quality: 'low',
    fileLabel: 'OTserver Otter JSON',
    downloadUrl: 'https://github.com/OTserverOtter/OTserver-otter/releases',
    steps: [
      'Windows 10+ uses native IP Helper, needs a separately installed Npcap for active PROFINET DCP, and falls back to passive Packet Monitor (pktmon); Linux requires root or CAP_NET_RAW. Then run otserver-otter doctor.',
      'List capture devices with otserver-otter interfaces.',
      'Run otserver-otter scan --target <network> --interface <id> --source-mac <mac> --output scan.json --ack-authorized.',
      'Optionally set SNMP v2c/v3 settings and credentials in otter.json or the Otter GUI; without them, SNMPv2c with community public is used.',
      'To import directly, add an OTserver URL, site ID, and user API key through otter.json or the documented flags and environment variable.',
    ],
    required:
      'A validated otserver-scan JSON file with schemaVersion 2 and a unique MAC address per device.',
    note: 'Native protocol, PROFINET, SNMP, and host self-report observations are high quality. ARP/OUI, CDP, LLDP, OPC UA asset, and OS fingerprint observations are medium quality. Credentials are never included in the export.',
  },
  {
    label: 'Siemens PRONETA',
    value: 'proneta',
    quality: 'high',
    fileLabel: 'PRONETA topology XML',
    steps: [
      'Discover the network in PRONETA and open the resulting topology.',
      'Export or save the topology as an XML file.',
      'Verify that every device to import has a MAC address.',
    ],
    required: 'A topology XML containing DeviceCollection / Device entries and a MAC per device.',
    note: 'Names, IP addresses, vendor, model, location, and topology metadata are imported when present. PRONETA versions may add or rename optional fields.',
  },
  {
    label: 'Nmap XML',
    value: 'nmap',
    quality: 'medium',
    fileLabel: 'Nmap scan XML',
    steps: [
      'Run Nmap with sufficient privileges from the same Ethernet network or VLAN as the devices so it can discover MAC addresses.',
      'Replace the example network with the network you are authorized to scan, then run the combined TCP and UDP command below.',
      'The command queries Siemens S7, EtherNet/IP, BACnet, Omron FINS, and Tridium Niagara Fox services.',
      'Verify that the wanted hosts are marked up and have a MAC address in the XML.',
    ],
    command:
      'sudo nmap -O -PR -R -sS -sU -p T:102,1911,4911,9600,44818,U:9600,44818,47808 --script s7-info,enip-info,bacnet-info,omron-info,fox-info -oX nmap.xml 192.168.1.0/24',
    required: 'An Nmap -oX file with an up host, an IP address, and a MAC address for every asset.',
    note: 'Only scan authorized OT networks during an approved window. These are Nmap discovery/version scripts. Hosts without a MAC address are skipped, and OS detection may be incomplete when the selected ICS ports do not include both an open and a closed TCP port.',
  },
] as const

export type ImportSource = (typeof importSources)[number]['value']
