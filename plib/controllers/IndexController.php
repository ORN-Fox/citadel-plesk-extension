<?php

class IndexController extends pm_Controller_Action
{
    public function indexAction()
    {
        $domainId = filter_var($this->_getParam('site_id'), FILTER_VALIDATE_INT);
        if (!$domainId || $domainId < 1) {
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