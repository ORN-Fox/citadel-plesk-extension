<?php

require_once __DIR__ . '/Constants.php';

class CitadelSecurityScannerProjectDiscovery
{
    public function getCandidateRoots(pm_Domain $domain)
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

    public function isYarnBerryLockfile($lockfile)
    {
        $header = file_get_contents($lockfile, false, null, 0, 4096);
        return is_string($header) && strpos($header, '__metadata:') !== false;
    }

    public function getComposerLockVersions($root)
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

    public function getNpmLockVersions($root)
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

    public function getInstalledVersion($package, array $versions)
    {
        return isset($versions[$package]) ? implode(', ', array_unique($versions[$package])) : '';
    }

    public function getInstalledPackageCount($tool, $root)
    {
        if ($tool === CitadelSecurityScannerConstants::COMPOSER) {
            if (!is_file($root . DIRECTORY_SEPARATOR . 'composer.lock')) {
                return null;
            }
            return count($this->getComposerLockVersions($root));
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
}
