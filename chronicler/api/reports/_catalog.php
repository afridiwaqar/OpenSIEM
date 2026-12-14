<?php
// /var/www/chronicler/api/reports/_catalog.php
// Control catalog for the Compliance Evidence report.  Include only: not an endpoint.
//
// HOW TO READ AND EDIT THIS FILE
//  * Each control lists the evidence AREAS (E1..E9, defined in compliance.php) that support it, and how:
//      'direct'     OpenSIEM's own records directly show that this activity is happening
//      'supporting' OpenSIEM contributes evidence, but other evidence is needed to satisfy the control
//    A control with no areas is shown as "Not evidenced by OpenSIEM": it is listed on purpose, so a
//    reader can see where the boundary of this product's evidence lies.
//  * Identifiers were checked against the published frameworks. Titles are SHORTENED paraphrases, not the
//    standards' wording: the standard itself is the authority. The mapping of controls to evidence areas is
//    OpenSIEM's own judgement and should be reviewed by your compliance lead or auditor before it is relied on.
//  * To add a control, add one line. To change how strongly an area supports it, change 'direct'/'supporting'.

const COMP_FRAMEWORKS = [
    'iso27001' => ['name' => 'ISO/IEC 27001:2022', 'detail' => 'Annex A controls', 'group' => 'iso'],
    'soc2'     => ['name' => 'SOC 2', 'detail' => 'AICPA Trust Services Criteria (2017, with 2022 revised points of focus)', 'group' => 'soc2'],
    'nist80053'=> ['name' => 'NIST SP 800-53 Rev. 5', 'detail' => 'Security and privacy controls', 'group' => 'nist'],
    'nistcsf'  => ['name' => 'NIST CSF 2.0', 'detail' => 'Cybersecurity Framework subcategories', 'group' => 'nist'],
];

const COMP_AREAS = [
    'E1' => ['title' => 'Log collection and coverage',        'purpose' => 'Are the organisation\'s systems sending logs, and without gaps?'],
    'E3' => ['title' => 'Log retention and protection',       'purpose' => 'Are logs kept for the configured period, verified and protected?'],
    'E4' => ['title' => 'Monitoring and detection',           'purpose' => 'Are detection rules and threat indicators in place, current and firing?'],
    'E5' => ['title' => 'Event assessment and incident response', 'purpose' => 'Are alerts triaged, prioritised, escalated and closed in good time?'],
    'E6' => ['title' => 'Incident records and evidence',      'purpose' => 'Are the facts of each incident captured and kept?'],
    'E7' => ['title' => 'Access to the SIEM',                 'purpose' => 'Who can use and change OpenSIEM, and is that access kept tidy?'],
    'E8' => ['title' => 'Audit trail of administrative actions', 'purpose' => 'Are administrative actions in OpenSIEM itself recorded?'],
    'E9' => ['title' => 'Time synchronisation',               'purpose' => 'Can the clocks behind the timestamps be trusted?'],
];

// [framework, id, short title, [area => strength], optional note]
const COMP_CONTROLS = [
    // ---- ISO/IEC 27001:2022 Annex A ----
    ['iso27001', 'A.5.18', 'Access rights',                                  ['E7' => 'direct']],
    ['iso27001', 'A.5.24', 'Incident management planning and preparation',   ['E5' => 'supporting'], 'The escalation workflow and response targets support this; the plan itself is a document OpenSIEM does not hold.'],
    ['iso27001', 'A.5.25', 'Assessment and decision on information security events', ['E5' => 'direct']],
    ['iso27001', 'A.5.26', 'Response to information security incidents',     ['E5' => 'direct']],
    ['iso27001', 'A.5.27', 'Learning from information security incidents',   ['E4' => 'supporting'], 'Recurring detections are listed, but a lessons-learned review is not recorded in OpenSIEM.'],
    ['iso27001', 'A.5.28', 'Collection of evidence',                         ['E6' => 'direct', 'E3' => 'supporting']],
    ['iso27001', 'A.5.33', 'Protection of records',                          ['E3' => 'direct', 'E7' => 'supporting']],
    ['iso27001', 'A.6.8',  'Information security event reporting',           ['E5' => 'supporting']],
    ['iso27001', 'A.8.2',  'Privileged access rights',                       ['E7' => 'direct']],
    ['iso27001', 'A.8.5',  'Secure authentication',                          ['E7' => 'supporting'], 'Account lockout is evidenced; multi-factor authentication is not available in this version.'],
    ['iso27001', 'A.8.15', 'Logging',                                        ['E1' => 'direct', 'E3' => 'direct', 'E8' => 'supporting']],
    ['iso27001', 'A.8.16', 'Monitoring activities',                          ['E4' => 'direct', 'E1' => 'supporting', 'E5' => 'supporting']],
    ['iso27001', 'A.8.17', 'Clock synchronization',                          ['E9' => 'supporting'], 'OpenSIEM timestamps logs on arrival but does not record whether the clocks involved are synchronised.'],

    // ---- SOC 2 Trust Services Criteria ----
    ['soc2', 'CC6.1', 'Logical access security over information assets',     ['E7' => 'direct', 'E3' => 'supporting']],
    ['soc2', 'CC6.2', 'User registration and authorisation',                 ['E7' => 'supporting']],
    ['soc2', 'CC6.3', 'Modification and removal of access',                  ['E7' => 'supporting']],
    ['soc2', 'CC7.1', 'Detection of configuration changes and vulnerabilities', [], 'OpenSIEM does not scan for vulnerabilities or track configuration changes.'],
    ['soc2', 'CC7.2', 'Monitoring of system components for anomalies',       ['E1' => 'direct', 'E4' => 'direct']],
    ['soc2', 'CC7.3', 'Evaluation of security events',                       ['E5' => 'direct']],
    ['soc2', 'CC7.4', 'Incident response',                                   ['E5' => 'direct', 'E6' => 'supporting']],
    ['soc2', 'CC7.5', 'Recovery from security incidents',                    [], 'Recovery activities are not recorded in OpenSIEM.'],

    // ---- NIST SP 800-53 Rev. 5 ----
    ['nist80053', 'AC-2',  'Account Management',                              ['E7' => 'direct']],
    ['nist80053', 'AU-2',  'Event Logging',                                   ['E1' => 'direct']],
    ['nist80053', 'AU-3',  'Content of Audit Records',                        ['E1' => 'supporting'], 'Records carry time, source system, process and message text. User and outcome fields are not stored separately.'],
    ['nist80053', 'AU-4',  'Audit Log Storage Capacity',                      ['E3' => 'supporting']],
    ['nist80053', 'AU-6',  'Audit Record Review, Analysis, and Reporting',    ['E4' => 'direct', 'E5' => 'direct']],
    ['nist80053', 'AU-7',  'Audit Record Reduction and Report Generation',    ['E4' => 'supporting'], 'Log search and report generation are provided by OpenSIEM; no figure here is derived from them.'],
    ['nist80053', 'AU-8',  'Time Stamps',                                     ['E9' => 'supporting'], 'See ISO A.8.17: clock synchronisation is not evidenced.'],
    ['nist80053', 'AU-9',  'Protection of Audit Information',                 ['E3' => 'direct', 'E7' => 'supporting']],
    ['nist80053', 'AU-11', 'Audit Record Retention',                          ['E3' => 'direct']],
    ['nist80053', 'AU-12', 'Audit Record Generation',                         ['E1' => 'direct']],
    ['nist80053', 'SI-4',  'System Monitoring',                               ['E4' => 'direct', 'E1' => 'supporting']],
    ['nist80053', 'IR-4',  'Incident Handling',                               ['E5' => 'direct']],
    ['nist80053', 'IR-5',  'Incident Monitoring',                             ['E5' => 'direct']],
    ['nist80053', 'IR-6',  'Incident Reporting',                              ['E5' => 'supporting']],

    // ---- NIST CSF 2.0 ----
    ['nistcsf', 'PR.PS-04', 'Log records are generated and available for continuous monitoring', ['E1' => 'direct']],
    ['nistcsf', 'DE.CM-03', 'Personnel activity and technology usage are monitored',             ['E4' => 'supporting']],
    ['nistcsf', 'DE.CM-09', 'Hardware, software and data are monitored for adverse events',      ['E1' => 'direct', 'E4' => 'direct']],
    ['nistcsf', 'DE.AE-02', 'Potentially adverse events are analysed',                           ['E4' => 'direct']],
    ['nistcsf', 'DE.AE-03', 'Information is correlated from multiple sources',                   ['E4' => 'direct']],
    ['nistcsf', 'DE.AE-06', 'Adverse event information is provided to authorised staff and tools', ['E5' => 'supporting']],
    ['nistcsf', 'DE.AE-07', 'Threat intelligence is integrated into the analysis',               ['E4' => 'direct']],
    ['nistcsf', 'DE.AE-08', 'Incidents are declared when criteria are met',                      ['E5' => 'supporting']],
    ['nistcsf', 'RS.MA-02', 'Incident reports are triaged and validated',                        ['E5' => 'direct']],
    ['nistcsf', 'RS.MA-03', 'Incidents are categorised and prioritised',                         ['E5' => 'direct']],
    ['nistcsf', 'RS.MA-04', 'Incidents are escalated or elevated as needed',                     ['E5' => 'direct']],
    ['nistcsf', 'RS.AN-06', 'Investigation actions are recorded; integrity and provenance preserved', ['E6' => 'direct']],
    ['nistcsf', 'RS.AN-07', 'Incident data and metadata are collected; integrity and provenance preserved', ['E6' => 'direct']],
];
