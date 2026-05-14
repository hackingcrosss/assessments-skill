---
name: physical-security-recon
description: >
  Building perimeter assessment, entrance/exit mapping, lock type identification,
  camera placement analysis, badge/access card system identification, dumpster
  diving preparation, tailgating opportunity identification. Use when planning
  physical security assessments or physical penetration tests.
---

# Physical Security Reconnaissance

## Purpose

Conduct thorough reconnaissance of physical security controls, building layouts,
access mechanisms, and surveillance systems prior to an authorized physical
penetration test. Effective physical recon identifies entry points, security
gaps, guard patterns, and social engineering opportunities that inform the
test plan and maximize the assessment's value.

## Prerequisites

- **Tools**: Camera (covert), binoculars, notepad, Google Maps/Earth, OSINT
  tools, RF scanner, Proxmark3, lock pick set, USB Rubber Ducky
- **Equipment**: Appropriate attire for blending in, clipboard, fake ID badge
  template, high-visibility vest, hard hat (pretext-dependent)
- **Access**: Written authorization letter (carry at all times), emergency
  contact numbers, rules of engagement document
- **Scope**: Explicit written authorization for physical security assessment

## Core Workflow

### Phase 1 - Remote Reconnaissance

Gather intelligence about the target facility before any on-site activity.

```
# Satellite and street-level imagery analysis
1. Google Maps/Earth: Capture aerial views of the facility
   - Map building footprint and surrounding terrain
   - Identify parking lots, loading docks, emergency exits
   - Note adjacent buildings and shared walls
   - Measure perimeter length and identify fence lines

2. Google Street View: Virtual walkthrough of the perimeter
   - Document visible cameras and their apparent coverage angles
   - Note signage (company name, suite numbers, security warnings)
   - Identify visitor parking areas and main entrances
   - Check for badge readers visible from the street

3. Public records research
   - County assessor records for building floor plans
   - Building permit filings (may include floor plans, electrical)
   - Fire marshal inspection reports
   - Zoning and occupancy records

4. Corporate intelligence gathering
   - LinkedIn for security staff identification (titles, tenure)
   - Job postings for security roles (reveal technologies used)
   - Company website for office locations and contact info
   - Social media for employee badge photos (identify badge vendor)
   - Glassdoor reviews mentioning security procedures
```

### Phase 2 - Perimeter Assessment

Document the physical boundary and outer security controls.

```
# Perimeter documentation checklist
1. Boundary identification
   - Fence type: chain-link, wrought iron, concrete, bollards
   - Fence height and condition (holes, gaps, damage)
   - Anti-climb measures: barbed wire, razor wire, anti-climb paint
   - Gate types: vehicle, pedestrian, emergency
   - Gate security: card reader, guard, intercom, open

2. Perimeter surveillance
   - Camera locations and types (PTZ, fixed, dome, bullet)
   - Camera coverage gaps and blind spots
   - Lighting conditions (well-lit, shadows, dark areas)
   - Motion-activated lights or sensors
   - Time of day when lighting changes

3. Vehicle access
   - Gate operation: automatic, guard-controlled, badge-activated
   - Barrier type: arm gate, bollards, tire spikes
   - Delivery entrance procedures
   - Visitor parking proximity to building entrances
   - License plate recognition systems

4. Natural access points
   - Drainage ditches or culverts under fences
   - Adjacent property with uncontrolled access
   - Wooded areas providing concealment
   - Rooftop access from adjacent buildings
```

### Phase 3 - Entrance and Exit Mapping

Document all building access points and their security controls.

```
# Entrance/exit documentation
1. Main entrance assessment
   - Reception desk: staffed, hours, visitor sign-in process
   - Mantrap or vestibule: single door, dual door, turnstile
   - Badge reader type: card, fob, biometric, PIN pad
   - Guard presence: armed/unarmed, contract/proprietary
   - Visitor management: pre-registration, escort requirement

2. Secondary entrances
   - Side doors: propped open patterns, smoker doors
   - Loading dock: staffed, camera coverage, scheduling
   - Parking garage access: badge required, tailgate risk
   - Stairwell doors: alarmed, badge-controlled, unlocked
   - Roof access: locked, alarmed, accessible from fire escape

3. Emergency exits
   - Crash bar doors: alarmed or unalarmed
   - Emergency exit locations relative to secure areas
   - Re-entry capability from emergency exits
   - Integration with fire alarm system

4. After-hours access patterns
   - Reduced staffing hours
   - Cleaning crew entry procedures and times
   - Overnight security guard patrol routes and frequency
   - Badge-only access after business hours
```

### Phase 4 - Access Control System Identification

Identify and document electronic access control systems.

```
# Access control technology identification
1. Card reader identification
   - HID iCLASS: rectangular, typically black with LED
   - HID ProxPoint: small, round, proximity reader
   - HID multiCLASS: supports multiple card technologies
   - ASSA ABLOY: various form factors
   - Honeywell: OmniProx, OmniAssure readers
   - Manufacturer logos or model numbers visible on readers

2. Card/badge technology identification
   - 125 kHz proximity (HID ProxCard, EM4100): thick cards
   - 13.56 MHz smart cards (iCLASS, MIFARE, DESFire): thinner
   - Dual-frequency cards: support both 125 kHz and 13.56 MHz
   - Mobile credentials: phone-based access
   - Photo observation: card color, branding, visible technology

3. Biometric systems
   - Fingerprint scanners: location, make/model
   - Iris scanners: typically at secure areas
   - Facial recognition cameras: placement and coverage
   - Multi-factor: badge + biometric, badge + PIN

4. Access control panel identification
   - Panel brand visible in utility closets
   - Common systems: Lenel, C-CURE, Genetec, Honeywell
   - Network connectivity: wired to readers, IP-based
   - Integration with video surveillance system
```

### Phase 5 - Surveillance System Analysis

Map and analyze camera systems and monitoring capabilities.

```
# Camera system documentation
1. Camera inventory
   - For each camera, record:
     * Location (GPS or relative to landmarks)
     * Type: dome, bullet, PTZ, covert
     * Estimated focal length / field of view
     * Mounting height and angle
     * IR capability for night vision (visible IR LEDs)
     * Wired vs wireless (antenna presence)

2. Coverage analysis
   - Map camera fields of view on facility diagram
   - Identify overlap areas (well-covered zones)
   - Identify blind spots (unmonitored areas)
   - Note areas between cameras with no coverage
   - Assess coverage of all entry/exit points

3. Monitoring assessment
   - Security Operations Center (SOC) location
   - Monitoring: live, recorded only, or hybrid
   - Guard station with monitor banks (visible through windows)
   - Response time observations (test with benign activity)

4. Recording infrastructure
   - NVR/DVR location (if identifiable)
   - Estimated retention period (ask during social engineering)
   - Cloud vs local storage indicators
   - Network cameras: visible IP addresses on devices
```

### Phase 6 - Social Engineering Preparation

Develop pretexts and identify social engineering opportunities.

```
# Social engineering reconnaissance
1. Employee behavior observation
   - Badge visibility: worn on lanyard, clipped to belt, in pocket
   - Tailgating frequency at controlled doors
   - Smoking areas near badge-controlled doors
   - Lunch hour patterns and external food delivery
   - Employee attire and dress code for blending in

2. Pretext development
   - Common vendors observed on-site (IT, cleaning, food service)
   - Delivery services used (FedEx, UPS, food delivery)
   - Construction or maintenance work in progress
   - IT support visit patterns
   - Visitor frequency and typical visitor types

3. Information gathering points
   - Reception desk information willingness
   - Building directory or tenant listing
   - Posted schedules or announcements
   - Wi-Fi network names (SSIDs) visible from outside
   - Organizational charts visible in common areas

4. Tailgating opportunities
   - Rush hour congestion at entrances (morning, lunch, evening)
   - Doors held open by courtesy
   - Delivery entrance during active deliveries
   - Group entry after fire drill or evacuation
   - Smoking area re-entry through propped doors
```

### Phase 7 - Dumpster Diving and Waste Analysis Preparation

Plan secure waste assessment for information disclosure.

```
# Waste analysis preparation
1. Dumpster location and access
   - Dumpster/bin locations relative to building
   - Enclosure: fenced, locked, open access
   - Pickup schedule (observe waste management visits)
   - Best time for access (after hours, weekends)
   - Recycling bins separate from general waste

2. Document destruction assessment
   - Shredder presence (cross-cut vs strip-cut)
   - Shred bins: locked consoles, vendor (Iron Mountain, Shred-it)
   - Pickup schedule for shred bins
   - Compliance with document retention policies

3. Electronic waste
   - E-waste disposal location and method
   - Hard drive destruction: on-site shredder, degausser
   - Old equipment staging areas
   - Media sanitization procedures

4. Target materials
   - Printed documents: org charts, phone lists, network diagrams
   - Post-it notes with credentials or PINs
   - Discarded badges or access cards
   - USB drives, CDs, backup media
   - Shipping labels with internal addresses and contacts
```

## Quick Reference

| Observation Target   | Key Indicators                        | Documentation Method     |
|----------------------|---------------------------------------|--------------------------|
| Card readers         | Brand, model, LED color, form factor  | Photo, notes             |
| Cameras              | Type, location, coverage angle        | Map overlay, photos      |
| Locks                | Brand, type (pin tumbler, electronic) | Photo, notation          |
| Guards               | Hours, routes, response patterns      | Time-stamped log         |
| Badge cards          | Color, technology, wear method        | Discreet photo           |
| Entrances            | Controls, hours, traffic patterns     | Diagram with annotations |

| Pretext Category  | Example Cover Story                      | Props Needed              |
|-------------------|------------------------------------------|---------------------------|
| IT Support        | Scheduled server maintenance              | Laptop bag, polo shirt    |
| Delivery          | Package delivery requiring signature      | Uniform, package          |
| Contractor        | HVAC inspection or fire alarm testing     | Hi-vis vest, clipboard    |
| New Employee      | First day, lost badge, need directions    | Business casual attire    |
| Vendor Visit      | Scheduled meeting with specific employee  | Business attire, laptop   |

## Constraints

- Carry the written authorization letter at all times during on-site activities
- Never break locks, damage property, or force entry unless explicitly authorized
- Immediately identify yourself if confronted by law enforcement
- Do not photograph individuals without consent or engagement authorization
- Follow all rules of engagement regarding restricted areas and escalation
- Abort and contact the emergency liaison if detained or questioned by police
- Never conduct physical recon at facilities not explicitly named in scope
- Document all activities with timestamps for the engagement report
- Do not remove items from dumpsters unless waste analysis is in scope
- Comply with all local trespassing and privacy laws at all times
