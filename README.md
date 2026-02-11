# Ransomware-Research-Grade

	This repository contains information on detection and hunting queries that might assist in identifying and avoiding these novel threats
	
# Common detection query based on ransomware behavior

**Shadow Copy Deletion via vssadmin or wmic**

	DeviceProcessEvents
	| where FileName in~ ("vssadmin.exe", "wmic.exe")
	| where
		(
			FileName =~ "vssadmin.exe"
			and ProcessCommandLine has_all ("shadows", "delete", "/quiet")
		)
		or
		(
			FileName =~ "wmic.exe"
			and ProcessCommandLine has_all ("shadowcopy", "delete")
		)

**If attackers rename the binary but keep command-line behavior:**

	DeviceProcessEvents
	| where ProcessCommandLine has_any ("vssadmin", "wmic")
	| where
		(ProcessCommandLine has_all ("shadows", "delete", "/quiet"))
		or
		(ProcessCommandLine has_all ("shadowcopy", "delete"))


**High-Signal SOC Version (Recommended)**

	DeviceProcessEvents
	| where ProcessCommandLine has_any ("vssadmin", "wmic")
	| where
		ProcessCommandLine has_all ("shadows", "delete")
	| project Timestamp, DeviceName, AccountName,
			  FileName, ProcessCommandLine,
			  InitiatingProcessFileName,
			  InitiatingProcessCommandLine


# MITRE ATT&CK Mapping (above query)

	●	T1490 – Inhibit System Recovery
	
	●	T1486 – Data Encrypted for Impact (ransomware pre-encryption stage)

**Based on the Ransomware Threat Intelligence Report, this repository contains information on detection and hunting queries that might assist in identifying and avoiding these novel threats**

	●	AvosLocker Ransomware - https://medium.com/@raviprakashmishra_26632/ransomware-threat-intelligence-report-avoslocker-a3a7693f5a82?postPublishedType=initial
	
	●	DireWolf  Ransomware - https://medium.com/@raviprakashmishra_26632/direwolf-ransomware-threat-intelligence-report-ca63512fecf5?postPublishedType=initial
	
	●	BlackSnake  Ransomware - https://medium.com/@raviprakashmishra_26632/blacksnake-ransomware-threat-intelligence-report-4d81541c0f2e



