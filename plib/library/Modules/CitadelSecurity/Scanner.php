<?php

require_once __DIR__ . '/Scanner/Constants.php';
require_once __DIR__ . '/Scanner/ProjectDiscovery.php';
require_once __DIR__ . '/Scanner/CommandRuntime.php';
require_once __DIR__ . '/Scanner/ReportParsing.php';
require_once __DIR__ . '/Scanner/AuditExecution.php';

class Modules_CitadelSecurity_Modules_CitadelSecurity_Scanner
{
    private CitadelSecurityScannerProjectDiscovery $projectDiscovery;
    private CitadelSecurityScannerAuditExecution $auditRunner;

    public function __construct()
    {
        $this->projectDiscovery = new CitadelSecurityScannerProjectDiscovery();
        $commandRuntime = new CitadelSecurityScannerCommandRuntime();
        $reportParser = new CitadelSecurityScannerReportParsing($this->projectDiscovery);
        $this->auditRunner = new CitadelSecurityScannerAuditExecution(
            $commandRuntime,
            $this->projectDiscovery,
            $reportParser
        );
    }

    public function scan(pm_Domain $domain)
    {
        $results = [
            CitadelSecurityScannerConstants::COMPOSER => ['status' => 'skipped', 'message' => 'Aucun projet Composer détecté.', 'findings' => []],
            CitadelSecurityScannerConstants::NODE => ['status' => 'skipped', 'message' => 'Aucun projet Node.js détecté.', 'findings' => []],
        ];
        $projectRoots = [CitadelSecurityScannerConstants::COMPOSER => null, CitadelSecurityScannerConstants::NODE => null];

        if (!$domain->hasHosting()) {
            return $this->addSummaries($results, $projectRoots, $domain);
        }

        $roots = $this->projectDiscovery->getCandidateRoots($domain);
        foreach ($roots as $root) {
            $composerManifest = $root . DIRECTORY_SEPARATOR . 'composer.json';
            if ($results[CitadelSecurityScannerConstants::COMPOSER]['status'] === 'skipped' && is_file($composerManifest)) {
                $projectRoots[CitadelSecurityScannerConstants::COMPOSER] = $root;
                $results[CitadelSecurityScannerConstants::COMPOSER] = $this->auditRunner->auditProject(
                    CitadelSecurityScannerConstants::COMPOSER,
                    $root,
                    is_file($root . DIRECTORY_SEPARATOR . 'composer.lock'),
                    ['audit', '--locked', '--format=json', '--no-interaction'],
                    'composer.lock absent: audit Composer indisponible.',
                    $domain
                );
            }

            $nodeManifest = $root . DIRECTORY_SEPARATOR . 'package.json';
            if ($results[CitadelSecurityScannerConstants::NODE]['status'] === 'skipped' && is_file($nodeManifest)) {
                $projectRoots[CitadelSecurityScannerConstants::NODE] = $root;
                $yarnLock = $root . DIRECTORY_SEPARATOR . 'yarn.lock';
                $npmLock = $root . DIRECTORY_SEPARATOR . 'package-lock.json';

                if (is_file($yarnLock)) {
                    $isBerry = $this->projectDiscovery->isYarnBerryLockfile($yarnLock);
                    $results[CitadelSecurityScannerConstants::NODE] = $this->auditRunner->auditProject(
                        $isBerry
                            ? CitadelSecurityScannerConstants::YARN_BERRY
                            : CitadelSecurityScannerConstants::YARN_CLASSIC,
                        $root,
                        true,
                        $isBerry
                            ? [CitadelSecurityScannerConstants::NPM, 'audit', '--json', '--recursive']
                            : ['audit', '--json'],
                        ''
                    );
                    $results[CitadelSecurityScannerConstants::NODE]['tool'] = 'Yarn';
                } elseif (is_file($npmLock)) {
                    $results[CitadelSecurityScannerConstants::NODE] = $this->auditRunner->auditProject(
                        CitadelSecurityScannerConstants::NPM,
                        $root,
                        true,
                        ['audit', '--json', '--no-fund', '--no-progress'],
                        ''
                    );
                    $results[CitadelSecurityScannerConstants::NODE]['tool'] = 'npm';
                } else {
                    $results[CitadelSecurityScannerConstants::NODE] = [
                        'status' => 'unavailable',
                        'message' => 'package.json detecte, mais aucun package-lock.json ou yarn.lock.',
                        'findings' => [],
                    ];
                }
            }
        }

        return $this->addSummaries($results, $projectRoots, $domain);
    }

    private function addSummaries(array $results, array $projectRoots, $domain)
    {
        $summaries = [];
        foreach ([CitadelSecurityScannerConstants::COMPOSER, CitadelSecurityScannerConstants::NODE] as $tool) {
            $root = $projectRoots[$tool];
            if ($root === null) {
                $summaries[$tool] = ['packages' => 0, 'updates' => 0, 'vulnerable' => 0];
                continue;
            }

            $findings = $results[$tool]['findings'] ?? [];
            $vulnerablePackages = array_unique(array_column($findings, 'package'));
            $summaries[$tool] = [
                'packages' => $this->projectDiscovery->getInstalledPackageCount($tool, $root),
                'updates' => $this->auditRunner->getAvailableUpdateCount(
                    $tool,
                    $root,
                    $domain,
                    $results[$tool]['tool'] ?? CitadelSecurityScannerConstants::NPM
                ),
                'vulnerable' => count($vulnerablePackages),
            ];
        }

        $updatesKnown = true;
        $updatesTotal = 0;
        $packagesKnown = true;
        $packagesTotal = 0;
        foreach ([CitadelSecurityScannerConstants::COMPOSER, CitadelSecurityScannerConstants::NODE] as $tool) {
            if ($projectRoots[$tool] !== null && $summaries[$tool]['updates'] === null) {
                $updatesKnown = false;
            } elseif ($summaries[$tool]['updates'] !== null) {
                $updatesTotal += $summaries[$tool]['updates'];
            }

            if ($projectRoots[$tool] !== null && $summaries[$tool]['packages'] === null) {
                $packagesKnown = false;
            } elseif ($summaries[$tool]['packages'] !== null) {
                $packagesTotal += $summaries[$tool]['packages'];
            }
        }

        $results['summary'] = [
            'packages' => $packagesKnown ? $packagesTotal : null,
            'updates' => $updatesKnown ? $updatesTotal : null,
            'vulnerable' => $summaries[CitadelSecurityScannerConstants::COMPOSER]['vulnerable']
                + $summaries[CitadelSecurityScannerConstants::NODE]['vulnerable'],
            'byTool' => $summaries,
        ];

        return $results;
    }
}
