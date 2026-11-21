<?php

class IndexController extends pm_Controller_Action
{
    public function indexAction()
    {
        $client = pm_Session::getClient();
        $scanner = new Modules_CitadelSecurity_Modules_CitadelSecurity_Scanner();
        $domains = [];
        $findings = [];
        $summary = [
            'domains' => 0,
            'vulnerableDomains' => 0,
            'advisories' => 0,
            'needsReview' => 0,
        ];

        foreach (pm_Domain::getAllDomains() as $domain) {
            $domainId = $domain->getId();
            if (!$client->isAdmin() && !$client->hasAccessToDomain($domainId)) {
                continue;
            }

            $results = $scanner->scan($domain);
            $hasScannedProject = false;
            $needsReview = false;
            $domainFindings = [];
            foreach (['composer', 'node'] as $tool) {
                $toolResults = $results[$tool];
                if ($toolResults['status'] !== 'skipped') {
                    $hasScannedProject = true;
                }
                if (in_array($toolResults['status'], ['error', 'unavailable'], true)) {
                    $needsReview = true;
                }

                foreach ($toolResults['findings'] as $finding) {
                    $finding['domainId'] = $domainId;
                    $finding['domainName'] = $domain->getDisplayName();
                    $finding['tool'] = $tool === 'composer' ? 'Composer' : ($toolResults['tool'] ?? 'npm');
                    $domainFindings[] = $finding;
                }
            }

            $vulnerablePackages = $results['summary']['vulnerable'];
            if ($needsReview) {
                $summary['needsReview']++;
            }
            if ($vulnerablePackages > 0) {
                $status = 'vulnerable';
                $statusLabel = 'Vulnérable';
                $statusClass = 'pul-label--danger';
                $summary['vulnerableDomains']++;
            } elseif ($needsReview) {
                $status = 'review';
                $statusLabel = 'À vérifier';
                $statusClass = 'pul-label--warning';
            } elseif ($hasScannedProject) {
                $status = 'clean';
                $statusLabel = 'Aucune vulnérabilité détectée';
                $statusClass = 'pul-label--success';
            } else {
                $status = 'no-project';
                $statusLabel = 'Aucun projet détecté';
                $statusClass = '';
            }

            $domains[] = [
                'id' => $domainId,
                'name' => $domain->getDisplayName(),
                'status' => $status,
                'statusLabel' => $statusLabel,
                'statusClass' => $statusClass,
                'vulnerablePackages' => $vulnerablePackages,
                'advisories' => count($domainFindings),
            ];
            $findings = array_merge($findings, $domainFindings);
            $summary['domains']++;
            $summary['advisories'] += count($domainFindings);
        }

        $this->view->domains = $domains;
        $this->view->findings = $findings;
        $this->view->summary = $summary;
    }

    public function scanAction()
    {
        $domainId = filter_var($this->_getParam('site_id'), FILTER_VALIDATE_INT);
        if ($domainId === false || $domainId === null || $domainId < 1) {
            throw new pm_Exception('Identifiant de domaine invalide.');
        }

        $client = pm_Session::getClient();
        if (!$client->isAdmin() && !$client->hasAccessToDomain($domainId)) {
            throw new pm_Exception('Accés refusé à ce domaine.');
        }

        $domain = pm_Domain::getByDomainId($domainId);
        $scanner = new Modules_CitadelSecurity_Modules_CitadelSecurity_Scanner();
        $this->view->domainName = $domain->getDisplayName();
        $this->view->results = $scanner->scan($domain);
    }
}