<?php
namespace fucodo\accountSwitcher\Controller;

/*
 * This file is part of the fucodo.accountSwitcher package.
 */

use fucodo\accountSwitcher\Service\ImpersonationService;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Mvc\Controller\RestController;
use Neos\Flow\Mvc\View\JsonView;
use Neos\Flow\Security\AccountRepository;
use Neos\Flow\Security\Context;

class ImpersonationController extends RestController
{

    /**
     * @var string
     */
    protected $defaultViewObjectName = JsonView::class;

    /**
     * A list of IANA media types which are supported by this controller
     *
     * @var array
     */
    protected $supportedMediaTypes = ['application/json'];

    #[Flow\Inject]
    protected ImpersonationService $impersonationService;

    #[Flow\Inject]
    protected Context $securityContext;

    #[Flow\Inject]
    protected AccountRepository $accountRepository;

    /**
     * @Flow\SkipCsrfProtection
     * @param string $accountIdentifier
     * @param string $authenticationProviderName
     * @throws \Neos\Flow\Mvc\Exception\StopActionException
     */
    public function switchAction(string $accountIdentifier, string $authenticationProviderName = 'DefaultProvider'): void
    {
        $account = $this->accountRepository->findActiveByAccountIdentifierAndAuthenticationProviderName($accountIdentifier, $authenticationProviderName);
        if (!$account instanceof \Neos\Flow\Security\Account) {
            $this->throwStatus(404, 'Account not found');
        }
        $this->impersonationService->impersonate($account);
        $this->view->assign('value', ['status' => 'success']);
    }

    /**
     * @Flow\SkipCsrfProtection
     */
    public function resetAction(): void
    {
        $this->impersonationService->reset();
        $this->view->assign('value', ['status' => 'success']);
    }

    /**
     * @Flow\SkipCsrfProtection
     * @return void
     */
    public function currentAccountAction(): void
    {
        $this->view->assign('value', [
            'securityContext' => $this->securityContext->getAccount()?->getAccountIdentifier() ?? '',
            'impersonationService' => $this->impersonationService->getImpersonatedAccount()?->getAccountIdentifier() ?? '',
        ]);
    }
}
