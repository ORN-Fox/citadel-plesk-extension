<?php

class Modules_CitadelSecurity_CustomButtons extends pm_Hook_CustomButtons
{
    public function getButtons()
    {
        return [
            [
                'place' => self::PLACE_DOMAIN_PROPERTIES_DYNAMIC,
                'section' => self::SECTION_DOMAIN_PROPS_DYNAMIC_DEV_TOOLS,
                'title' => 'Citadel sécurité',
                'description' => 'Verifier les dépendances de ce domaine',
                'icon' => pm_Context::getBaseUrl() . 'images/shield.svg',
                'link' => pm_Context::getActionUrl('index', 'scan'),
                'contextParams' => true,
            ],
        ];
    }
}