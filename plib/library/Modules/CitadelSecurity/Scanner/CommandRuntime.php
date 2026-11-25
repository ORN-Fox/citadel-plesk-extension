<?php

require_once __DIR__ . '/Constants.php';

class CitadelSecurityScannerCommandRuntime
{
    public function getProcessIdentity()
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

    public function findComposerCommand($phpBinary)
    {
        foreach ($this->getComposerPharCandidates() as $candidate) {
            if (is_file($candidate) && is_readable($candidate)) {
                return [$phpBinary, $candidate];
            }
        }

        $path = getenv('PATH');
        if (is_string($path) && $path !== '') {
            foreach (explode(PATH_SEPARATOR, $path) as $directory) {
                $names = [CitadelSecurityScannerConstants::COMPOSER, 'composer.phar'];
                if (DIRECTORY_SEPARATOR === '\\') {
                    $names = ['composer.exe', 'composer.bat', 'composer.cmd', 'composer.phar', CitadelSecurityScannerConstants::COMPOSER];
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

    public function findNodeCommand($binary)
    {
        $directories = $this->getPleskNodeBinDirectories();
        $path = getenv('PATH');
        if (is_string($path) && $path !== '') {
            $directories = [...explode(PATH_SEPARATOR, $path), ...$directories];
        }

        $directories = array_unique(array_filter($directories, function ($directory) {
            return is_string($directory) && $directory !== '';
        }));
        foreach ($directories as $directory) {
            $names = [$binary];
            if (DIRECTORY_SEPARATOR === '\\') {
                $names = ["{$binary}.exe", "{$binary}.bat", "{$binary}.cmd", $binary];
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
                $directories = [...$directories, ...$matches];
            }
        }

        return $directories;
    }

    public function getProcessEnvironment()
    {
        $environment = getenv();
        if (!is_array($environment)) {
            return null;
        }

        $path = $environment['PATH'] ?? '';
        $directories = $this->getPleskNodeBinDirectories();
        if ($directories) {
            $environment['PATH'] = implode(PATH_SEPARATOR,
                [...$directories, ...($path !== '' ? [$path] : [])]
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

    public function getDomainPhpBinary(pm_Domain $domain)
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
            $candidates[] = "/opt/plesk/php/{$version}/bin/php";
        }
        $pleskPhpBinaries = glob('/opt/plesk/php/*/bin/php');
        if (is_array($pleskPhpBinaries)) {
            $candidates = [...$candidates, ...$pleskPhpBinaries];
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
}
