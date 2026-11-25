<?php

require_once __DIR__ . '/Constants.php';
require_once __DIR__ . '/CommandRuntime.php';
require_once __DIR__ . '/ProjectDiscovery.php';
require_once __DIR__ . '/ReportParsing.php';

class CitadelSecurityScannerAuditExecution
{
    public function __construct(
        private CitadelSecurityScannerCommandRuntime $commandRuntime,
        private CitadelSecurityScannerProjectDiscovery $projectDiscovery,
        private CitadelSecurityScannerReportParsing $reportParser
    ) {
    }

    public function auditProject($tool, $root, $hasLockfile, array $arguments, $missingLockMessage, ?pm_Domain $domain = null)
    {
        if (!$hasLockfile) {
            return ['status' => 'unavailable', 'message' => $missingLockMessage, 'findings' => []];
        }

        $binary = strpos($tool, CitadelSecurityScannerConstants::YARN_PREFIX) === 0 ? CitadelSecurityScannerConstants::YARN : $tool;
        if ($tool === CitadelSecurityScannerConstants::COMPOSER) {
            $phpBinary = $domain ? $this->commandRuntime->getDomainPhpBinary($domain) : PHP_BINARY;
            if ($phpBinary === null) {
                return [
                    'status' => 'unavailable',
                    'message' => 'Le PHP CLI du handler configuré pour ce domaine est introuvable.',
                    'findings' => [],
                ];
            }

            $composerCommand = $this->commandRuntime->findComposerCommand($phpBinary);
            if ($composerCommand === null) {
                return [
                    'status' => 'unavailable',
                    'message' => 'Composer est introuvable. Installez l’extension PHP Composer de Plesk ou rendez son exécutable accessible dans le PATH du processus Plesk.',
                    'findings' => [],
                    'runtime' => $phpBinary,
                ];
            }
            $command = [...$composerCommand, ...$arguments];
        } else {
            $binaryCommand = $this->commandRuntime->findNodeCommand($binary);
            if ($binaryCommand === null) {
                return [
                    'status' => 'unavailable',
                    'message' => ($binary === CitadelSecurityScannerConstants::YARN
                            ? 'Yarn'
                            : CitadelSecurityScannerConstants::NPM)
                        . ' est introuvable dans le PATH du processus Plesk et les chemins Node.js gérés par Plesk.',
                    'findings' => [],
                ];
            }
            $command = [...$binaryCommand, ...$arguments];
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $process = @proc_open($command, $descriptors, $pipes, $root, $this->commandRuntime->getProcessEnvironment());
        if (!is_resource($process)) {
            return [
                'status' => 'error',
                'message' => "Impossible de lancer {$binary}.",
                'findings' => [],
                'runtime' => $tool === CitadelSecurityScannerConstants::COMPOSER ? $phpBinary : null,
            ];
        }

        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        $errorOutput = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);
        if (strpos($tool, CitadelSecurityScannerConstants::YARN_PREFIX) === 0) {
            $yarnReport = $this->reportParser->parseYarnReport($output, $this->projectDiscovery->getNpmLockVersions($root));
            if (!$yarnReport['valid']) {
                $message = $exitCode === 127 || stripos($errorOutput, 'not recognized') !== false
                    ? 'yarn est introuvable sur le serveur.'
                    : $this->getAuditFailureMessage('Yarn', $exitCode, $errorOutput, $output);
                if (stripos($errorOutput . $output, 'EACCES') !== false) {
                    $message .= ' (processus exécuté sous ' . $this->commandRuntime->getProcessIdentity() . ')';
                }

                return [
                    'status' => 'error',
                    'message' => $message,
                    'findings' => [],
                    'runtime' => null,
                ];
            }
            $findings = $yarnReport['findings'];
        } else {
            $report = $tool === CitadelSecurityScannerConstants::COMPOSER ? $this->reportParser->decodeJsonObject($output) : json_decode($output, true);
            if ($tool === CitadelSecurityScannerConstants::NPM && !is_array($report)) {
                $report = $this->reportParser->decodeJsonObject($output);
            }
            $reportKey = $tool === CitadelSecurityScannerConstants::COMPOSER ? 'advisories' : 'vulnerabilities';
            $hasReportData = is_array($report) && isset($report[$reportKey]) && is_array($report[$reportKey]);
            if ($tool === CitadelSecurityScannerConstants::NPM && is_array($report)
                && isset($report['advisories']) && is_array($report['advisories'])) {
                $hasReportData = true;
            }
            if (!$hasReportData) {
                if ($tool === CitadelSecurityScannerConstants::COMPOSER
                    && $exitCode === 0
                    && preg_match('/No (?:locked )?packages - skipping audit\./i', $errorOutput)) {
                    return [
                        'status' => 'complete',
                        'message' => 'Aucune dépendance verrouillée à auditer.',
                        'findings' => [],
                    ];
                }

                return [
                    'status' => 'error',
                    'message' => $tool === CitadelSecurityScannerConstants::COMPOSER
                        ? $this->getAuditFailureMessage($tool, $exitCode, $errorOutput, $output)
                        : ($exitCode === 127 || stripos($errorOutput, 'not recognized') !== false
                            ? "{$binary} est introuvable sur le serveur."
                            : $this->getAuditFailureMessage($tool, $exitCode, $errorOutput, $output)),
                    'findings' => [],
                    'runtime' => $tool === CitadelSecurityScannerConstants::COMPOSER ? $phpBinary : null,
                ];
            }

            $findings = $tool === CitadelSecurityScannerConstants::COMPOSER
                ? $this->reportParser->parseComposerFindings($report, $this->projectDiscovery->getComposerLockVersions($root))
                : $this->reportParser->parseNpmFindings($report, $this->projectDiscovery->getNpmLockVersions($root));
        }

        return [
            'status' => 'complete',
            'message' => count($findings) . ' paquet(s) vulnerable(s).',
            'findings' => $findings,
            'runtime' => $tool === CitadelSecurityScannerConstants::COMPOSER ? $phpBinary : null,
        ];
    }

    private function getAuditFailureMessage($tool, $exitCode, $errorOutput, $output = '')
    {
        if ($tool === CitadelSecurityScannerConstants::COMPOSER) {
            $details = trim($errorOutput) !== '' ? trim($errorOutput) : trim($output);
            if ($details !== '') {
                return "Composer n’a pas pu produire son rapport (code {$exitCode}) : " . substr($details, 0, 500);
            }
            return "La commande Composer/PHP a échoué (code {$exitCode}). Vérifiez le PHP CLI utilisé et l’accès au PHAR Composer.";
        }

        $details = trim($errorOutput) !== '' ? trim($errorOutput) : trim($output);
        if ($details !== '') {
            return "Le scan {$tool} a échoué (code {$exitCode}) : " . substr($details, 0, 500);
        }

        return "Le rapport JSON de {$tool} est invalide ou incomplet.";
    }

    public function getAvailableUpdateCount($tool, $root, $domain, $nodeTool = CitadelSecurityScannerConstants::NPM)
    {
        if ($tool === CitadelSecurityScannerConstants::COMPOSER) {
            $phpBinary = $this->commandRuntime->getDomainPhpBinary($domain);
            $composerCommand = $phpBinary !== null ? $this->commandRuntime->findComposerCommand($phpBinary) : null;
            if ($composerCommand === null) {
                return null;
            }
            $command = [...$composerCommand, ...['outdated', '--locked', '--format=json', '--no-interaction']];
        } else {
            $binary = stripos($nodeTool, CitadelSecurityScannerConstants::YARN) === 0
                ? CitadelSecurityScannerConstants::YARN
                : CitadelSecurityScannerConstants::NPM;
            $binaryCommand = $this->commandRuntime->findNodeCommand($binary);
            if ($binaryCommand === null) {
                return null;
            }
            $arguments = $binary === CitadelSecurityScannerConstants::YARN
                ? ['outdated', '--json']
                : ['outdated', '--json', '--no-fund', '--no-progress'];
            $command = [...$binaryCommand, ...$arguments];
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $process = @proc_open($command, $descriptors, $pipes, $root, $this->commandRuntime->getProcessEnvironment());
        if (!is_resource($process)) {
            return null;
        }

        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);

        if ($tool === CitadelSecurityScannerConstants::COMPOSER) {
            $report = $this->reportParser->decodeJsonObject($output);
            if (!is_array($report) || !isset($report['installed']) || !is_array($report['installed'])) {
                return null;
            }

            $count = 0;
            foreach ($report['installed'] as $package) {
                if (is_array($package) && isset($package['version'], $package['latest'])
                    && $package['version'] !== $package['latest']) {
                    $count++;
                }
            }

            return $count;
        }

        if ($tool === CitadelSecurityScannerConstants::NODE && $binary === CitadelSecurityScannerConstants::NPM) {
            $report = json_decode($output, true);
            if (!is_array($report)) {
                return trim($output) === '' && $exitCode === 0 ? 0 : null;
            }

            $count = 0;
            foreach ($report as $package) {
                if (is_array($package) && isset($package['current'], $package['latest'])
                    && $package['current'] !== $package['latest']) {
                    $count++;
                }
            }

            return $count;
        }

        return $this->reportParser->parseYarnOutdatedCount($output);
    }
}
