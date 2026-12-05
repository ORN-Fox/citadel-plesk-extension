<?php

require_once __DIR__ . '/Constants.php';
require_once __DIR__ . '/ProjectDiscovery.php';

class CitadelSecurityScannerReportParsing
{
    public function __construct(
        private CitadelSecurityScannerProjectDiscovery $projectDiscovery
    ) {}

    public function parseYarnOutdatedCount($output)
    {
        $tableFound = false;
        $count = 0;
        foreach (preg_split('/\r\n|\r|\n/', trim($output)) as $line) {
            $event = json_decode($line, true);
            if (!is_array($event) || ($event['type'] ?? '') !== 'table' || !isset($event['data']['head'], $event['data']['body'])) {
                continue;
            }

            $headers = array_map('strtolower', $event['data']['head']);
            $currentIndex = array_search('current', $headers, true);
            $latestIndex = array_search('latest', $headers, true);
            if ($currentIndex === false || $latestIndex === false) {
                continue;
            }

            $tableFound = true;
            foreach ($event['data']['body'] as $row) {
                if (is_array($row) && isset($row[$currentIndex], $row[$latestIndex])
                    && $row[$currentIndex] !== $row[$latestIndex]) {
                    $count++;
                }
            }
        }

        return $tableFound ? $count : null;
    }

    public function parseComposerFindings(array $report, array $installedVersions = [])
    {
        $findings = [];
        foreach (($report['advisories'] ?? []) as $package => $advisories) {
            foreach ((array) $advisories as $advisory) {
                if (!is_array($advisory)) {
                    continue;
                }

                $findings[] = [
                    'package' => $advisory['packageName'] ?? (string) $package,
                    'severity' => $advisory['severity'] ?? 'inconnue',
                    'severityClass' => $this->getSeverityClass($advisory['severity']),
                    'title' => $advisory['title'] ?? $advisory['cve'] ?? 'Avis de securite',
                    'url' => $advisory['link'] ?? '',
                    'versionAffected' => $advisory['affectedVersions'] ?? '',
                    'publishedAt' => isset($advisory['reportedAt']) ? substr($advisory['reportedAt'], 0, 10) : '',
                    'installedVersion' => $this->projectDiscovery->getInstalledVersion(
                        $advisory['packageName'] ?? (string) $package,
                        $installedVersions
                    ),
                ];
            }
        }

        return $findings;
    }

    public function decodeJsonObject($output)
    {
        $length = strlen($output);
        $start = null;
        $depth = 0;
        $inString = false;
        $escaped = false;

        for ($index = 0; $index < $length; $index++) {
            $character = $output[$index];
            if ($start === null) {
                if ($character === '{') {
                    $start = $index;
                    $depth = 1;
                }
                continue;
            }

            if ($inString) {
                if ($escaped) {
                    $escaped = false;
                } elseif ($character === '\\') {
                    $escaped = true;
                } elseif ($character === '"') {
                    $inString = false;
                }
                continue;
            }

            if ($character === '"') {
                $inString = true;
            } elseif ($character === '{') {
                $depth++;
            } elseif ($character === '}') {
                $depth--;
                if ($depth === 0) {
                    $report = json_decode(substr($output, $start, $index - $start + 1), true);
                    return is_array($report) ? $report : null;
                }
            }
        }

        return null;
    }

    public function parseYarnReport($output, array $installedVersions = [])
    {
        $output = preg_replace('/\x1B(?:\[[0-?]*[ -\/]*[@-~]|\][^\x07]*(?:\x07|\x1B\\\\))/', '', $output);
        $report = json_decode($output, true);
        if (is_array($report)) {
            $treeFindings = $this->parseYarnTreeFindings($report);
            if ($treeFindings) {
                return ['valid' => true, 'findings' => $treeFindings];
            }
            if (isset($report['vulnerabilities']) && is_array($report['vulnerabilities'])) {
                return ['valid' => true, 'findings' => $this->parseNpmFindings($report, $installedVersions)];
            }
            if (isset($report['advisories']) && is_array($report['advisories'])) {
                return ['valid' => true, 'findings' => $this->parseAdvisoryFindings($report['advisories'], $installedVersions)];
            }
        }

        $valid = false;
        $findings = [];
        $seenFindings = [];
        $objects = $this->extractTopLevelJsonObjects($output);
        foreach ($objects as $object) {
            $event = $object;

            $treeFindings = $this->parseYarnTreeFindings($event);
            if ($treeFindings) {
                foreach ($treeFindings as $finding) {
                    $key = $finding['package'] . '|' . $finding['title'] . '|' . $finding['severity'];
                    if (!isset($seenFindings[$key])) {
                        $seenFindings[$key] = true;
                        $findings[] = $finding;
                        $valid = true;
                    }
                }
                continue;
            }

            if (isset($event['vulnerabilities']) && is_array($event['vulnerabilities'])) {
                $newFindings = $this->parseNpmFindings($event, $installedVersions);
                foreach ($newFindings as $finding) {
                    $key = $finding['package'] . '|' . $finding['title'] . '|' . $finding['severity'];
                    if (!isset($seenFindings[$key])) {
                        $seenFindings[$key] = true;
                        $findings[] = $finding;
                        $valid = true;
                    }
                }
            } elseif (isset($event['advisories']) && is_array($event['advisories'])) {
                $newFindings = $this->parseAdvisoryFindings($event['advisories'], $installedVersions);
                foreach ($newFindings as $finding) {
                    $key = $finding['package'] . '|' . $finding['title'] . '|' . $finding['severity'];
                    if (!isset($seenFindings[$key])) {
                        $seenFindings[$key] = true;
                        $findings[] = $finding;
                        $valid = true;
                    }
                }
            }
        }

        foreach (preg_split('/\r\n|\r|\n/', trim($output)) as $line) {
            if ($line === '') {
                continue;
            }

            $event = json_decode($line, true);
            if (!is_array($event)) {
                continue;
            }

            $treeFindings = $this->parseYarnTreeFindings($event);
            if ($treeFindings) {
                foreach ($treeFindings as $finding) {
                    $key = $finding['package'] . '|' . $finding['title'] . '|' . $finding['severity'];
                    if (!isset($seenFindings[$key])) {
                        $seenFindings[$key] = true;
                        $findings[] = $finding;
                        $valid = true;
                    }
                }
                continue;
            }

            if (($event['type'] ?? '') === 'auditAdvisory') {
                $advisory = $event['data']['advisory'] ?? [];
                if (is_array($advisory)) {
                    $findings[] = [
                        'package' => $advisory['module_name'] ?? $advisory['package_name'] ?? 'Paquet inconnu',
                        'severity' => $advisory['severity'] ?? 'inconnue',
                        'severityClass' => $this->getSeverityClass($advisory['severity']),
                        'title' => $advisory['title'] ?? 'Avis de securite',
                        'url' => $advisory['url'] ?? '',
                        'versionAffected' => $advisory['vulnerable_versions'] ?? $advisory['range'] ?? '',
                        'publishedAt' => isset($advisory['created']) ? substr($advisory['created'], 0, 10) : '',
                        'installedVersion' => $this->projectDiscovery->getInstalledVersion(
                            $advisory['module_name'] ?? $advisory['package_name'] ?? '',
                            $installedVersions
                        ),
                    ];
                    $valid = true;
                }
            } elseif (($event['type'] ?? '') === 'auditSummary') {
                $valid = true;
            } elseif (isset($event['vulnerabilities']) && is_array($event['vulnerabilities'])) {
                $findings = [...$findings, ...$this->parseNpmFindings($event, $installedVersions)];
                $valid = true;
            } elseif (isset($event['advisories']) && is_array($event['advisories'])) {
                $findings = [...$findings, ...$this->parseAdvisoryFindings($event['advisories'], $installedVersions)];
                $valid = true;
            }
        }

        return ['valid' => $valid, 'findings' => $findings];
    }

    private function parseYarnTreeFindings(array $tree)
    {
        $findings = [];
        $visit = function (array $node) use (&$visit, &$findings) {
            if (isset($node['value'], $node['children'])
                && is_string($node['value']) && is_array($node['children'])) {
                $details = [];
                foreach ($node['children'] as $label => $value) {
                    if (is_string($label)) {
                        $details[strtolower($label)] = $value;
                    }
                }

                if (isset($details['severity']) || isset($details['issue']) || isset($details['id'])) {
                    $severity = strtolower((string) ($details['severity'] ?? 'inconnue'));
                    $title = $details['issue'] ?? $details['id'] ?? 'Avis de securite Yarn';
                    $findings[] = [
                        'package' => $node['value'],
                        'severity' => $severity,
                        'severityClass' => $this->getSeverityClass($severity),
                        'title' => is_scalar($title) ? (string) $title : 'Avis de securite Yarn',
                        'url' => $this->formatYarnTreeValue($details['url'] ?? ''),
                        'versionAffected' => $this->formatYarnTreeValue($details['vulnerable versions'] ?? ''),
                        'publishedAt' => '',
                        'installedVersion' => $this->formatYarnTreeValue($details['tree versions'] ?? ''),
                    ];
                    return;
                }
            }

            foreach ($node as $child) {
                if (is_array($child)) {
                    $visit($child);
                }
            }
        };

        $visit($tree);
        return $findings;
    }

    private function extractTopLevelJsonObjects($output)
    {
        $objects = [];
        $start = null;
        $depth = 0;
        $inString = false;
        $escaped = false;

        for ($index = 0, $length = strlen($output); $index < $length; $index++) {
            $character = $output[$index];

            if ($start === null) {
                if ($character === '{') {
                    $start = $index;
                    $depth = 1;
                    $inString = false;
                    $escaped = false;
                }
                continue;
            }

            if ($inString) {
                if ($escaped) {
                    $escaped = false;
                } elseif ($character === '\\') {
                    $escaped = true;
                } elseif ($character === '"') {
                    $inString = false;
                }
                continue;
            }

            if ($character === '"') {
                $inString = true;
            } elseif ($character === '{') {
                $depth++;
            } elseif ($character === '}') {
                $depth--;
                if ($depth === 0) {
                    $json = substr($output, $start, $index - $start + 1);
                    $object = json_decode($json, true);
                    if (is_array($object)) {
                        $objects[] = $object;
                    }
                    $start = null;
                }
            }
        }

        return $objects;
    }

    private function formatYarnTreeValue($value)
    {
        if (is_array($value)) {
            return implode(', ', array_map('strval', $value));
        }

        return is_scalar($value) ? (string) $value : '';
    }

    public function parseAdvisoryFindings(array $advisories, array $installedVersions = [])
    {
        $findings = [];
        foreach ($advisories as $package => $packageAdvisories) {
            foreach ((array) $packageAdvisories as $advisory) {
                if (!is_array($advisory)) {
                    continue;
                }

                $reportedVersions = [];
                foreach (($advisory['findings'] ?? []) as $advisoryFinding) {
                    if (is_array($advisoryFinding) && isset($advisoryFinding['version'])) {
                        $reportedVersions[] = $advisoryFinding['version'];
                    }
                }

                $packageName = $advisory['module_name'] ?? $advisory['package_name'] ?? (string) $package;
                $findings[] = [
                    'package' => $packageName,
                    'severity' => $advisory['severity'] ?? 'inconnue',
                    'severityClass' => $this->getSeverityClass($advisory['severity']),
                    'title' => $advisory['title'] ?? 'Avis de securite',
                    'url' => $advisory['url'] ?? $advisory['link'] ?? '',
                    'versionAffected' => $advisory['vulnerable_versions'] ?? $advisory['affected_versions'] ?? $advisory['range'] ?? '',
                    'publishedAt' => isset($advisory['created']) ? substr($advisory['created'], 0, 10) : '',
                    'installedVersion' => $reportedVersions
                        ? implode(', ', array_unique($reportedVersions))
                        : $this->projectDiscovery->getInstalledVersion($packageName, $installedVersions),
                ];
            }
        }

        return $findings;
    }

    public function parseNpmFindings(array $report, array $installedVersions = [])
    {
        if (!isset($report['vulnerabilities']) && isset($report['advisories']) && is_array($report['advisories'])) {
            return $this->parseAdvisoryFindings($report['advisories'], $installedVersions);
        }

        $findings = [];
        foreach (($report['vulnerabilities'] ?? []) as $package => $vulnerability) {
            if (!is_array($vulnerability)) {
                continue;
            }

            $title = 'Vulnerabilite npm';
            $url = '';
            $versionAffected = $vulnerability['range'] ?? '';
            $publishedAt = '';
            foreach (($vulnerability['via'] ?? []) as $advisory) {
                if (is_array($advisory)) {
                    $title = $advisory['title'] ?? $title;
                    $url = $advisory['url'] ?? $url;
                    $versionAffected = $advisory['range'] ?? $advisory['vulnerable_versions'] ?? $versionAffected;
                    $publishedAt = $advisory['created'] ?? $advisory['reportedAt'] ?? $publishedAt;
                    if ($title !== 'Vulnerabilite npm') {
                        break;
                    }
                }
            }

            $findings[] = [
                'package' => (string) $package,
                'severity' => $vulnerability['severity'] ?? 'inconnue',
                'severityClass' => $this->getSeverityClass($vulnerability['severity']),
                'title' => $title,
                'url' => $url,
                'versionAffected' => $versionAffected,
                'publishedAt' => $publishedAt !== '' ? substr($publishedAt, 0, 10) : '',
                'installedVersion' => $this->projectDiscovery->getInstalledVersion((string) $package, $installedVersions),
            ];
        }

        return $findings;
    }

    private function getSeverityClass(?string $severity)
    {
        switch ($severity) {
            case 'critical':
                return 'pul-label--danger';

            case 'high':
                return 'pul-label--warning';

            case 'medium':
            case 'moderate':
                return 'pul-label--moderate';

            case 'low':
                return 'pul-label--low';

            default:
                return '';
        }
    }
}
