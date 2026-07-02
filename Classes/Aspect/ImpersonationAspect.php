<?php

declare(strict_types=1);

namespace fucodo\accountSwitcher\Aspect;


use fucodo\accountSwitcher\Service\ImpersonationService;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Aop\JoinPointInterface;
use Neos\Flow\Security\Account;
use Neos\Flow\Security\Authentication\AuthenticationManagerInterface;
use Neos\Flow\Security\Authentication\TokenInterface;

/**
 * @Flow\Aspect
 */
class ImpersonationAspect
{
    /**
     * @Flow\Inject
     * @var ImpersonationService
     */
    protected $impersonationService;

    /**
     * @var bool
     */
    protected bool $alreadyAppliedImpersonaction = false;

    /**
     * @Flow\After("within(Neos\Flow\Security\Authentication\AuthenticationManagerInterface) && method(.*->authenticate())")
     * @param JoinPointInterface $joinPoint The current joinpoint
     * @return void
     * @throws \Exception
     */
    public function logManagerAuthenticate(JoinPointInterface $joinPoint): void
    {
        /** @var AuthenticationManagerInterface $proxy */
        $proxy = $joinPoint->getProxy();

        if ($this->alreadyAppliedImpersonaction === true) {
            $this->alreadyAppliedImpersonaction = true;
            return;
        }
        if ($proxy->getSecurityContext()->getAccount() === null) {
            $this->alreadyAppliedImpersonaction = true;
            return;
        }

        if ($this->impersonationService && $this->impersonationService->getImpersonatedAccount()) {
            $impersonation = $this->impersonationService->getImpersonatedAccount();
            foreach ($proxy->getSecurityContext()->getAuthenticationTokens() as $token) {
                $token->setAccount($impersonation);
            }
        }

        $this->alreadyAppliedImpersonaction = true;
    }
}
