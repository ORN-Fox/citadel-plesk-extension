<?php

class Modules_CitadelSecurity_Modules_CitadelSecurity_Scanner
{
    public function scan(pm_Domain $domain)
    {
        $results = [
            'composer' => ['status' => 'skipped', 'message' => 'Aucune application Laravel détectée.', 'findings' => []],
            'node' => ['status' => 'skipped', 'message' => 'Aucun projet Node.js détecté.', 'findings' => [], 'tool' => 'npm'],
        ];
        $projectRoots = ['composer' => null, 'node' => null];

        if (!$domain->hasHosting()) {
            return $this->addSummaries($results, $projectRoots, $domain);
        }

        $roots = $this->getCandidateRoots($domain);
        foreach ($roots as $root) {
            $composerManifest = $root . DIRECTORY_SEPARATOR . 'composer.json';
            if ($results['composer']['status'] === 'skipped' && is_file($composerManifest)) {
                $manifest = json_decode(file_get_contents($composerManifest), true);
                if ($this->isLaravelManifest($manifest)) {
                    $projectRoots['composer'] = $root;
                    $results['composer'] = $this->auditProject(
                        'composer',
                        $root,
                        is_file($root . DIRECTORY_SEPARATOR . 'composer.lock'),
                        ['audit', '--locked', '--format=json', '--no-interaction'],
                        'composer.lock absent: audit Composer indisponible.',
                        $domain
                    );
                }
            }

            $nodeManifest = $root . DIRECTORY_SEPARATOR . 'package.json';
            if ($results['node']['status'] === 'skipped' && is_file($nodeManifest)) {
                $projectRoots['node'] = $root;
                $yarnLock = $root . DIRECTORY_SEPARATOR . 'yarn.lock';
                $npmLock = $root . DIRECTORY_SEPARATOR . 'package-lock.json';

                if (is_file($yarnLock)) {
                    $isBerry = $this->isYarnBerryLockfile($yarnLock);
                    $results['node'] = $this->auditProject(
                        $isBerry ? 'yarn-berry' : 'yarn-classic',
                        $root,
                        true,
                        $isBerry ? ['npm', 'audit', '--json', '--recursive'] : ['audit', '--json'],
                        ''
                    );
                    $results['node']['tool'] = 'Yarn';
                } elseif (is_file($npmLock)) {
                    $results['node'] = $this->auditProject(
                        'npm',
                        $root,
                        true,
                        ['audit', '--json', '--no-fund', '--no-progress'],
                        ''
                    );
                } else {
                    $results['node'] = [
                        'status' => 'unavailable',
                        'message' => 'package.json detecte, mais aucun package-lock.json ou yarn.lock.',
                        'findings' => [],
                        'tool' => 'npm / Yarn',
                    ];
                }
            }
        }

        return $this->addSummaries($results, $projectRoots, $domain);
    }

    private function addSummaries(array $results, array $projectRoots, $domain)
    {
        $summaries = [];
        foreach (['composer', 'node'] as $tool) {
            $root = $projectRoots[$tool];
            if ($root === null) {
                $summaries[$tool] = ['packages' => 0, 'updates' => 0, 'vulnerable' => 0];
                continue;
            }

            $findings = $results[$tool]['findings'] ?? [];
            $vulnerablePackages = array_unique(array_column($findings, 'package'));
            $summaries[$tool] = [
                'packages' => $this->getInstalledPackageCount($tool, $root),
                'updates' => $this->getAvailableUpdateCount(
                    $tool,
                    $root,
                    $domain,
                    $results[$tool]['tool'] ?? 'npm'
                ),
                'vulnerable' => count($vulnerablePackages),
            ];
        }

        $updatesKnown = true;
        $updatesTotal = 0;
        $packagesKnown = true;
        $packagesTotal = 0;
        foreach (['composer', 'node'] as $tool) {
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
            'vulnerable' => $summaries['composer']['vulnerable'] + $summaries['node']['vulnerable'],
            'byTool' => $summaries,
        ];

        return $results;
    }

    private function getInstalledPackageCount($tool, $root)
    {
        if ($tool === 'composer') {
            $manifestFile = $root . DIRECTORY_SEPARATOR . 'composer.json';
            $manifest = is_file($manifestFile) ? json_decode(file_get_contents($manifestFile), true) : null;
            if (!is_array($manifest) || !is_file($root . DIRECTORY_SEPARATOR . 'composer.lock')) {
                return null;
            }

            $lockedPackages = $this->getComposerLockVersions($root);
            $packages = [];
            foreach (['require', 'require-dev'] as $section) {
                $requirements = $manifest[$section] ?? [];
                if (!is_array($requirements)) {
                    continue;
                }
                foreach (array_keys($requirements) as $package) {
                    if (isset($lockedPackages[$package])) {
                        $packages[$package] = true;
                    }
                }
            }

            return count($packages);
        }

        $manifestFile = $root . DIRECTORY_SEPARATOR . 'package.json';
        $manifest = is_file($manifestFile) ? json_decode(file_get_contents($manifestFile), true) : null;
        if (!is_array($manifest)) {
            return null;
        }

        $packages = [];
        foreach (['dependencies', 'devDependencies', 'optionalDependencies'] as $section) {
            $dependencies = $manifest[$section] ?? [];
            if (!is_array($dependencies)) {
                continue;
            }
            foreach (array_keys($dependencies) as $package) {
                $packages[$package] = true;
            }
        }

        return count($packages);
    }

    private function getAvailableUpdateCount($tool, $root, $domain, $nodeTool = 'npm')
    {
        if ($tool === 'composer') {
            $phpBinary = $this->getDomainPhpBinary($domain);
            $composerCommand = $phpBinary !== null ? $this->findComposerCommand($phpBinary) : null;
            if ($composerCommand === null) {
                return null;
            }
            $command = array_merge($composerCommand, ['outdated', '--locked', '--format=json', '--no-interaction']);
        } else {
            $binary = stripos($nodeTool, 'yarn') === 0 ? 'yarn' : 'npm';
            $binaryCommand = $this->findNodeCommand($binary);
            if ($binaryCommand === null) {
                return null;
            }
            $arguments = $binary === 'yarn'
                ? ['outdated', '--json']
                : ['outdated', '--json', '--no-fund', '--no-progress'];
            $command = array_merge($binaryCommand, $arguments);
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $process = @proc_open($command, $descriptors, $pipes, $root, $this->getProcessEnvironment());
        if (!is_resource($process)) {
            return null;
        }

        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);

        if ($tool === 'composer') {
            $report = $this->decodeJsonObject($output);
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

        if ($tool === 'node' && $binary === 'npm') {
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

        return $this->parseYarnOutdatedCount($output);
    }

    private function parseYarnOutdatedCount($output)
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

    private function getCandidateRoots(pm_Domain $domain)
    {
        $homePath = realpath($domain->getHomePath());
        $documentRoot = realpath($domain->getDocumentRoot());
        if (!$homePath || !$documentRoot || !$this->isPathWithin($documentRoot, $homePath)) {
            return [];
        }

        $candidates = [$documentRoot, dirname($documentRoot), $homePath];
        $roots = [];
        foreach ($candidates as $candidate) {
            $path = realpath($candidate);
            if ($path && $this->isPathWithin($path, $homePath) && !in_array($path, $roots, true)) {
                $roots[] = $path;
            }
        }

        return $roots;
    }

    private function isPathWithin($path, $parent)
    {
        $path = rtrim(str_replace('\\', '/', $path), '/') . '/';
        $parent = rtrim(str_replace('\\', '/', $parent), '/') . '/';
        if (DIRECTORY_SEPARATOR === '\\') {
            $path = strtolower($path);
            $parent = strtolower($parent);
        }

        return strpos($path, $parent) === 0;
    }

    private function isLaravelManifest($manifest)
    {
        if (!is_array($manifest)) {
            return false;
        }

        foreach (['require', 'require-dev'] as $section) {
            if (isset($manifest[$section]['laravel/framework'])) {
                return true;
            }
        }

        return false;
    }

    private function isYarnBerryLockfile($lockfile)
    {
        $header = file_get_contents($lockfile, false, null, 0, 4096);
        return is_string($header) && strpos($header, '__metadata:') !== false;
    }

    private function auditProject($tool, $root, $hasLockfile, array $arguments, $missingLockMessage, ?pm_Domain $domain = null)
    {
        if (!$hasLockfile) {
            return ['status' => 'unavailable', 'message' => $missingLockMessage, 'findings' => []];
        }

        $binary = strpos($tool, 'yarn-') === 0 ? 'yarn' : $tool;
        if ($tool === 'composer') {
            $phpBinary = $domain ? $this->getDomainPhpBinary($domain) : PHP_BINARY;
            if ($phpBinary === null) {
                return [
                    'status' => 'unavailable',
                    'message' => 'Le PHP CLI du handler configuré pour ce domaine est introuvable.',
                    'findings' => [],
                ];
            }

            $composerCommand = $this->findComposerCommand($phpBinary);
            if ($composerCommand === null) {
                return [
                    'status' => 'unavailable',
                    'message' => 'Composer est introuvable. Installez l’extension PHP Composer de Plesk ou rendez son exécutable accessible dans le PATH du processus Plesk.',
                    'findings' => [],
                    'runtime' => $phpBinary,
                ];
            }
            $command = array_merge($composerCommand, $arguments);
        } else {
            $binaryCommand = $this->findNodeCommand($binary);
            if ($binaryCommand === null) {
                return [
                    'status' => 'unavailable',
                    'message' => ($binary === 'yarn' ? 'Yarn' : 'npm')
                        . ' est introuvable dans le PATH du processus Plesk et les chemins Node.js gérés par Plesk.',
                    'findings' => [],
                ];
            }
            $command = array_merge($binaryCommand, $arguments);
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $process = @proc_open($command, $descriptors, $pipes, $root, $this->getProcessEnvironment());
        if (!is_resource($process)) {
            return [
                'status' => 'error',
                'message' => 'Impossible de lancer ' . $binary . '.',
                'findings' => [],
                'runtime' => $tool === 'composer' ? $phpBinary : null,
            ];
        }

        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        $errorOutput = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);
        if (strpos($tool, 'yarn-') === 0) {
            $yarnReport = $this->parseYarnReport($output, $this->getNpmLockVersions($root));
            if (!$yarnReport['valid']) {
                $message = $exitCode === 127 || stripos($errorOutput, 'not recognized') !== false
                    ? 'yarn est introuvable sur le serveur.'
                    : $this->getAuditFailureMessage('Yarn', $exitCode, $errorOutput, $output);
                if (stripos($errorOutput . $output, 'EACCES') !== false) {
                    $message .= ' (processus exécuté sous ' . $this->getProcessIdentity() . ')';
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
            $report = $tool === 'composer'
                ? $this->decodeJsonObject($output)
                : json_decode($output, true);
            if ($tool === 'npm' && !is_array($report)) {
                $report = $this->decodeJsonObject($output);
            }
            $reportKey = $tool === 'composer' ? 'advisories' : 'vulnerabilities';
            $hasReportData = is_array($report)
                && isset($report[$reportKey])
                && is_array($report[$reportKey]);
            if ($tool === 'npm' && is_array($report)
                && isset($report['advisories']) && is_array($report['advisories'])) {
                $hasReportData = true;
            }
            if (!$hasReportData) {
                if ($tool === 'composer' && $exitCode === 0 && preg_match('/No (?:locked )?packages - skipping audit\./i', $errorOutput)) {
                    return [
                        'status' => 'complete',
                        'message' => 'Aucune dépendance verrouillée à auditer.',
                        'findings' => [],
                    ];
                }

                return [
                    'status' => 'error',
                    'message' => $tool === 'composer'
                        ? $this->getAuditFailureMessage($tool, $exitCode, $errorOutput, $output)
                        : ($exitCode === 127 || stripos($errorOutput, 'not recognized') !== false
                            ? $binary . ' est introuvable sur le serveur.'
                            : $this->getAuditFailureMessage($tool, $exitCode, $errorOutput, $output)),
                    'findings' => [],
                    'runtime' => $tool === 'composer' ? $phpBinary : null,
                ];
            }

            $findings = $tool === 'composer'
                ? $this->parseComposerFindings($report, $this->getComposerLockVersions($root))
                : $this->parseNpmFindings($report, $this->getNpmLockVersions($root));
        }

        return [
            'status' => 'complete',
            'message' => count($findings) . ' paquet(s) vulnerable(s).',
            'findings' => $findings,
            'runtime' => $tool === 'composer' ? $phpBinary : null,
        ];
    }

    private function getAuditFailureMessage($tool, $exitCode, $errorOutput, $output = '')
    {
        if ($tool === 'composer') {
            $details = trim($errorOutput) !== '' ? trim($errorOutput) : trim($output);
            if ($details !== '') {
                return 'Composer n’a pas pu produire son rapport (code ' . $exitCode . ') : '
                    . substr($details, 0, 500);
            }
            return 'La commande Composer/PHP a échoué (code ' . $exitCode . '). Vérifiez le PHP CLI utilisé et l’accès au PHAR Composer.';
        }

        $details = trim($errorOutput) !== '' ? trim($errorOutput) : trim($output);
        if ($details !== '') {
            return 'Le scan ' . $tool . ' a échoué (code ' . $exitCode . ') : '
                . substr($details, 0, 500);
        }

        return 'Le rapport JSON de ' . $tool . ' est invalide ou incomplet.';
    }

    private function getProcessIdentity()
    {
        if (!function_exists('posix_geteuid')) {
            return 'UID inconnu';
        }

        $uid = posix_geteuid();
        $groups = [];
        if (function_exists('posix_getgroups')) {
            foreach (posix_getgroups() as $groupId) {
                $group = function_exists('posix_getgrgid') ? posix_getgrgid($groupId) : false;
                $groups[] = is_array($group) && isset($group['name'])
                    ? $group['name'] . ':' . $groupId
                    : (string) $groupId;
            }
        }

        if (function_exists('posix_getpwuid')) {
            $identity = posix_getpwuid($uid);
            if (is_array($identity) && isset($identity['name'])) {
                return $identity['name'] . ' (UID ' . $uid . ', groupes '
                    . ($groups ? implode(',', $groups) : 'indisponibles') . ')';
            }
        }

        return 'UID ' . $uid . ', groupes ' . ($groups ? implode(',', $groups) : 'indisponibles');
    }

    private function findComposerCommand($phpBinary)
    {
        foreach ($this->getComposerPharCandidates() as $candidate) {
            if (is_file($candidate) && is_readable($candidate)) {
                return [$phpBinary, $candidate];
            }
        }

        $path = getenv('PATH');
        if (is_string($path) && $path !== '') {
            foreach (explode(PATH_SEPARATOR, $path) as $directory) {
                $names = ['composer', 'composer.phar'];
                if (DIRECTORY_SEPARATOR === '\\') {
                    $names = ['composer.exe', 'composer.bat', 'composer.cmd', 'composer.phar', 'composer'];
                }
                foreach ($names as $name) {
                    $candidate = rtrim($directory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $name;
                    if (!is_file($candidate) || (DIRECTORY_SEPARATOR !== '\\' && !is_executable($candidate))) {
                        continue;
                    }
                    $extension = strtolower(pathinfo($candidate, PATHINFO_EXTENSION));
                    if ($extension === 'phar') {
                        return [$phpBinary, $candidate];
                    }
                    if (DIRECTORY_SEPARATOR === '\\' && in_array($extension, ['bat', 'cmd'], true)) {
                        $commandInterpreter = getenv('COMSPEC');
                        return [is_string($commandInterpreter) && $commandInterpreter !== '' ? $commandInterpreter : 'cmd.exe', '/c', $candidate];
                    }
                    return [$candidate];
                }
            }
        }

        return null;
    }

    private function findNodeCommand($binary)
    {
        $directories = $this->getPleskNodeBinDirectories();
        $path = getenv('PATH');
        if (is_string($path) && $path !== '') {
            $directories = array_merge(explode(PATH_SEPARATOR, $path), $directories);
        }

        $directories = array_unique(array_filter($directories, function ($directory) {
            return is_string($directory) && $directory !== '';
        }));
        foreach ($directories as $directory) {
            $names = [$binary];
            if (DIRECTORY_SEPARATOR === '\\') {
                $names = [$binary . '.exe', $binary . '.bat', $binary . '.cmd', $binary];
            }
            foreach ($names as $name) {
                $candidate = rtrim($directory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $name;
                if (!is_file($candidate) || (DIRECTORY_SEPARATOR !== '\\' && !is_executable($candidate))) {
                    continue;
                }

                $extension = strtolower(pathinfo($candidate, PATHINFO_EXTENSION));
                if (DIRECTORY_SEPARATOR === '\\' && in_array($extension, ['bat', 'cmd'], true)) {
                    $commandInterpreter = getenv('COMSPEC');
                    return [is_string($commandInterpreter) && $commandInterpreter !== '' ? $commandInterpreter : 'cmd.exe', '/c', $candidate];
                }

                return [$candidate];
            }
        }

        return null;
    }

    private function getPleskNodeBinDirectories()
    {
        $directories = [];
        foreach (['/opt/plesk/node/*/bin', '/opt/plesk/_node_/*/bin'] as $pattern) {
            $matches = glob($pattern, GLOB_ONLYDIR);
            if (is_array($matches)) {
                $directories = array_merge($directories, $matches);
            }
        }

        return $directories;
    }

    private function getProcessEnvironment()
    {
        $environment = getenv();
        if (!is_array($environment)) {
            return null;
        }

        $path = isset($environment['PATH']) ? $environment['PATH'] : '';
        $directories = $this->getPleskNodeBinDirectories();
        if ($directories) {
            $environment['PATH'] = implode(
                PATH_SEPARATOR,
                array_merge($directories, $path !== '' ? [$path] : [])
            );
        }

        return $environment;
    }

    private function getComposerPharCandidates()
    {
        $candidates = [
            '/usr/lib/plesk-9.0/composer.phar',
            '/usr/lib64/plesk-9.0/composer.phar',
        ];
        $pleskDirectory = getenv('plesk_dir');
        if (!is_string($pleskDirectory) || $pleskDirectory === '') {
            $pleskDirectory = getenv('PLESK_DIR');
        }
        if (is_string($pleskDirectory) && $pleskDirectory !== '') {
            $candidates[] = rtrim($pleskDirectory, '\\/') . DIRECTORY_SEPARATOR . 'Additional'
                . DIRECTORY_SEPARATOR . 'Composer' . DIRECTORY_SEPARATOR . 'composer.phar';
        }

        return $candidates;
    }

    private function getDomainPhpBinary(pm_Domain $domain)
    {
        $roots = [
            $domain->getHomePath(),
            $domain->getDocumentRoot(),
        ];
        $documentRoot = $domain->getDocumentRoot();
        if (is_string($documentRoot)) {
            $roots[] = dirname($documentRoot);
        }

        $handler = null;
        foreach (array_unique(array_filter($roots, 'is_string')) as $root) {
            $versionFile = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . '.php-version';
            if (is_file($versionFile) && is_readable($versionFile)) {
                $handler = trim((string) file_get_contents($versionFile));
                if ($handler !== '') {
                    break;
                }
            }
        }

        if ($handler === null || $handler === '') {
            foreach (['getPhpHandlerId', 'getPhpVersion'] as $method) {
                if (method_exists($domain, $method)) {
                    $value = $domain->$method();
                    if (is_string($value) && $value !== '') {
                        $handler = $value;
                        break;
                    }
                }
            }
        }

        $version = null;
        if (is_string($handler) && preg_match('/plesk-php([0-9]{2})/i', $handler, $matches)) {
            $version = $matches[1][0] . '.' . $matches[1][1];
        } elseif (is_string($handler) && preg_match('/(?:^|[^0-9])([0-9]{1,2}\.[0-9]{1,2})(?:[^0-9]|$)/', $handler, $matches)) {
            $version = $matches[1];
        }

        $candidates = [];
        if ($version !== null) {
            $candidates[] = '/opt/plesk/php/' . $version . '/bin/php';
        }
        $pleskPhpBinaries = glob('/opt/plesk/php/*/bin/php');
        if (is_array($pleskPhpBinaries)) {
            $candidates = array_merge($candidates, $pleskPhpBinaries);
        }

        $path = getenv('PATH');
        if (is_string($path) && $path !== '') {
            foreach (explode(PATH_SEPARATOR, $path) as $directory) {
                $candidates[] = rtrim($directory, '\\/') . DIRECTORY_SEPARATOR
                    . (DIRECTORY_SEPARATOR === '\\' ? 'php.exe' : 'php');
            }
        }

        if (PHP_SAPI === 'cli') {
            $candidates[] = PHP_BINARY;
        }

        foreach (array_unique($candidates) as $candidate) {
            if (is_file($candidate)
                && (DIRECTORY_SEPARATOR === '\\' || is_executable($candidate))
                && $this->isPhpCli($candidate)) {
                return $candidate;
            }
        }

        return null;
    }

    private function isPhpCli($binary)
    {
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $process = @proc_open([$binary, '-r', 'echo PHP_SAPI;'], $descriptors, $pipes);
        if (!is_resource($process)) {
            return false;
        }

        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        return proc_close($process) === 0 && trim($output) === 'cli';
    }

    private function getComposerLockVersions($root)
    {
        $lockfile = $root . DIRECTORY_SEPARATOR . 'composer.lock';
        $lock = is_file($lockfile) ? json_decode(file_get_contents($lockfile), true) : null;
        $versions = [];
        if (!is_array($lock)) {
            return $versions;
        }

        foreach (['packages', 'packages-dev'] as $section) {
            foreach (($lock[$section] ?? []) as $package) {
                if (isset($package['name'], $package['version'])) {
                    $versions[$package['name']][] = $package['version'];
                }
            }
        }

        return $versions;
    }

    private function getNpmLockVersions($root)
    {
        $lockfile = $root . DIRECTORY_SEPARATOR . 'package-lock.json';
        $lock = is_file($lockfile) ? json_decode(file_get_contents($lockfile), true) : null;
        $versions = [];
        if (!is_array($lock)) {
            return $versions;
        }

        if (isset($lock['packages']) && is_array($lock['packages'])) {
            foreach ($lock['packages'] as $path => $package) {
                if (!is_array($package) || !isset($package['version'])) {
                    continue;
                }

                $name = $package['name'] ?? '';
                if ($name === '' && preg_match_all('~(?:^|/)node_modules/((?:@[^/]+/)?[^/]+)~', $path, $matches)) {
                    $name = end($matches[1]);
                }
                if ($name !== '') {
                    $versions[$name][] = $package['version'];
                }
            }
        }

        $addDependencies = function ($dependencies) use (&$addDependencies, &$versions) {
            foreach (($dependencies ?? []) as $name => $dependency) {
                if (!is_array($dependency)) {
                    continue;
                }
                if (isset($dependency['version'])) {
                    $versions[$name][] = $dependency['version'];
                }
                $addDependencies($dependency['dependencies'] ?? []);
            }
        };
        $addDependencies($lock['dependencies'] ?? []);

        foreach ($versions as $name => $packageVersions) {
            $versions[$name] = array_values(array_unique($packageVersions));
        }

        return $versions;
    }

    private function getInstalledVersion($package, array $versions)
    {
        return isset($versions[$package]) ? implode(', ', array_unique($versions[$package])) : '';
    }

    private function parseComposerFindings(array $report, array $installedVersions = [])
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
                    'installedVersion' => $this->getInstalledVersion(
                        $advisory['packageName'] ?? (string) $package,
                        $installedVersions
                    ),
                ];
            }
        }

        return $findings;
    }

    private function decodeJsonObject($output)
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

    private function parseYarnReport($output, array $installedVersions = [])
    {
        $output = preg_replace('/\x1B(?:\[[0-?]*[ -\/]*[@-~]|\][^\x07]*(?:\x07|\x1B\\\\))/', '', $output);
        $report = json_decode($output, true);
        if (is_array($report)) {
            if (isset($report['vulnerabilities']) && is_array($report['vulnerabilities'])) {
                return ['valid' => true, 'findings' => $this->parseNpmFindings($report, $installedVersions)];
            }
            if (isset($report['advisories']) && is_array($report['advisories'])) {
                return ['valid' => true, 'findings' => $this->parseAdvisoryFindings($report['advisories'], $installedVersions)];
            }
        }

        $valid = false;
        $findings = [];
        foreach (preg_split('/\r\n|\r|\n/', trim($output)) as $line) {
            if ($line === '') {
                continue;
            }

            $event = json_decode($line, true);
            if (!is_array($event)) {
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
                        'installedVersion' => $this->getInstalledVersion(
                            $advisory['module_name'] ?? $advisory['package_name'] ?? '',
                            $installedVersions
                        ),
                    ];
                    $valid = true;
                }
            } elseif (($event['type'] ?? '') === 'auditSummary') {
                $valid = true;
            } elseif (isset($event['vulnerabilities']) && is_array($event['vulnerabilities'])) {
                $findings = array_merge($findings, $this->parseNpmFindings($event, $installedVersions));
                $valid = true;
            } elseif (isset($event['advisories']) && is_array($event['advisories'])) {
                $findings = array_merge($findings, $this->parseAdvisoryFindings($event['advisories'], $installedVersions));
                $valid = true;
            }
        }

        return ['valid' => $valid, 'findings' => $findings];
    }

    private function parseAdvisoryFindings(array $advisories, array $installedVersions = [])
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
                        : $this->getInstalledVersion($packageName, $installedVersions),
                ];
            }
        }

        return $findings;
    }

    private function parseNpmFindings(array $report, array $installedVersions = [])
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
                'installedVersion' => $this->getInstalledVersion((string) $package, $installedVersions),
            ];
        }

        return $findings;
    }

    private function getSeverityClass(string | null $severity) {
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