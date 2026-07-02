<?php
declare(strict_types=1);

namespace fucodo\accountSwitcher\Service;

use Neos\Flow\Annotations as Flow;
use Neos\Flow\Security\Account;
use Neos\Flow\Security\AccountRepository;
use Neos\Flow\Security\Context as SecurityContext;
use Neos\Flow\Security\Exception\NoSuchRoleException;
use Neos\Flow\Security\Policy\PolicyService;
use Neos\Flow\Security\Policy\Role;

/**
 * Session-scoped service that manages a stack of "account switch" states.
 *
 * Each entry on the stack is a full snapshot of the overlay that should be
 * applied on top of the real authenticated identity:
 *
 *   - accountIdentifier / authenticationProviderName
 *       Impersonate a specific account. When null, no impersonation is active
 *       for this frame and the real authenticated account remains in effect.
 *
 *   - additionalRoles
 *       Role identifiers that should be added on top of whatever roles the
 *       Security\Context normally resolves (additive mode).
 *
 *   - exclusiveRoles
 *       When non-null, the role set is REPLACED with exactly these roles
 *       (plus their parent roles). Neos.Flow:Everybody and
 *       Neos.Flow:AuthenticatedUser are intentionally dropped in this mode.
 *
 * The service only stores intent. The actual overlay is applied by
 * {@see \fucodo\accountSwitcher\Aspect\AccountSwitcherAspect}, which intercepts
 * TokenInterface::getAccount() and Context::getRoles().
 *
 * @Flow\Scope("session")
 */
class ImpersonationService
{
    /**
     * @Flow\Inject
     * @var SecurityContext
     */
    protected $securityContext;

    /**
     * @Flow\Inject
     * @var AccountRepository
     */
    protected $accountRepository;

    /**
     * @Flow\Inject
     * @var PolicyService
     */
    protected $policyService;

    /**
     * @var array<int, array{
     *     accountIdentifier: ?string,
     *     authenticationProviderName: ?string,
     *     additionalRoles: string[],
     *     exclusiveRoles: ?string[]
     * }>
     */
    protected array $stack = [];

    // ---------------------------------------------------------------------
    // Account switching
    // ---------------------------------------------------------------------

    /**
     * Push a new frame that impersonates the given account.
     *
     * A fresh impersonation always starts without additional or exclusive
     * roles — those belonged to the previous identity and would leak
     * privileges across the switch otherwise.
     */
    public function impersonate(Account $account): void
    {
        $this->push([
            'accountIdentifier'          => $account->getAccountIdentifier(),
            'authenticationProviderName' => $account->getAuthenticationProviderName(),
            'additionalRoles'            => [],
            'exclusiveRoles'             => null,
        ]);
    }

    // ---------------------------------------------------------------------
    // Role simulation
    // ---------------------------------------------------------------------

    /**
     * Add a single role on top of whatever roles the current identity has.
     *
     * If the current frame is already in exclusive mode, the role is appended
     * to the exclusive set instead — otherwise a switch back to additive mode
     * would silently re-introduce Everybody/AuthenticatedUser and other roles
     * the caller just asked to be removed.
     */
    public function simulateRole(string $roleIdentifier): void
    {
        $this->policyService->getRole($roleIdentifier); // validate

        $base = $this->peek() ?? $this->emptyState();

        if ($base['exclusiveRoles'] !== null) {
            $roles   = $base['exclusiveRoles'];
            $roles[] = $roleIdentifier;

            $this->push([
                'accountIdentifier'          => $base['accountIdentifier'],
                'authenticationProviderName' => $base['authenticationProviderName'],
                'additionalRoles'            => [],
                'exclusiveRoles'             => array_values(array_unique($roles)),
            ]);
            return;
        }

        $roles   = $base['additionalRoles'];
        $roles[] = $roleIdentifier;

        $this->push([
            'accountIdentifier'          => $base['accountIdentifier'],
            'authenticationProviderName' => $base['authenticationProviderName'],
            'additionalRoles'            => array_values(array_unique($roles)),
            'exclusiveRoles'             => null,
        ]);
    }

    /**
     * Simulate that the account has exactly these roles — nothing else.
     * Parent roles are still resolved by the aspect (that's a hierarchy
     * concern, not an "extra role" concern).
     *
     * Passing an empty array is valid and means "no roles at all", which is
     * useful for testing what a completely unprivileged identity sees.
     *
     * All identifiers are validated up front, so a bad input leaves the
     * stack untouched.
     *
     * @param string[] $roleIdentifiers
     */
    public function simulateExactRoles(array $roleIdentifiers): void
    {
        foreach ($roleIdentifiers as $identifier) {
            $this->policyService->getRole($identifier);
        }

        $base = $this->peek() ?? $this->emptyState();

        $this->push([
            'accountIdentifier'          => $base['accountIdentifier'],
            'authenticationProviderName' => $base['authenticationProviderName'],
            'additionalRoles'            => [],
            'exclusiveRoles'             => array_values(array_unique($roleIdentifiers)),
        ]);
    }

    /** Convenience wrapper for the single-role case. */
    public function simulateExactRole(string $roleIdentifier): void
    {
        $this->simulateExactRoles([$roleIdentifier]);
    }

    // ---------------------------------------------------------------------
    // Stack control
    // ---------------------------------------------------------------------

    /** Undo the most recent switch. */
    public function revert(): void
    {
        if ($this->stack === []) {
            return;
        }
        array_pop($this->stack);
        $this->securityContext->refreshTokens();
    }

    /** Drop all switches and return to the real authenticated state. */
    public function reset(): void
    {
        $this->stack = [];
        $this->securityContext->refreshTokens();
    }

    // ---------------------------------------------------------------------
    // Introspection (for the aspect and for UI indicators)
    // ---------------------------------------------------------------------

    public function isActive(): bool
    {
        return $this->stack !== [];
    }

    public function getImpersonatedAccount(): ?Account
    {
        $top = $this->peek();
        if ($top === null || $top['accountIdentifier'] === null) {
            return null;
        }
        return $this->accountRepository->findByAccountIdentifierAndAuthenticationProviderName(
            $top['accountIdentifier'],
            $top['authenticationProviderName']
        );
    }

    /**
     * Roles to add on top in additive mode. Empty in exclusive mode.
     *
     * @return Role[]
     */
    public function getSimulatedRoles(): array
    {
        $top = $this->peek();
        if ($top === null) {
            return [];
        }
        return $this->resolveRoles($top['additionalRoles']);
    }

    /**
     * Full replacement role set in exclusive mode, or null if additive.
     *
     * @return Role[]|null
     */
    public function getExclusiveRoles(): ?array
    {
        $top = $this->peek();
        if ($top === null || $top['exclusiveRoles'] === null) {
            return null;
        }
        return $this->resolveRoles($top['exclusiveRoles']);
    }

    /**
     * Depth of the switch stack. Useful for breadcrumbs like "A → B → C".
     */
    public function getDepth(): int
    {
        return count($this->stack);
    }

    /**
     * Raw stack for debugging / UI. Do not mutate.
     *
     * @return array<int, array{
     *     accountIdentifier: ?string,
     *     authenticationProviderName: ?string,
     *     additionalRoles: string[],
     *     exclusiveRoles: ?string[]
     * }>
     */
    public function getStack(): array
    {
        return $this->stack;
    }

    // ---------------------------------------------------------------------
    // Internals
    // ---------------------------------------------------------------------

    private function push(array $state): void
    {
        $this->stack[] = $state;
        $this->securityContext->refreshTokens();
    }

    /**
     * @return array{
     *     accountIdentifier: ?string,
     *     authenticationProviderName: ?string,
     *     additionalRoles: string[],
     *     exclusiveRoles: ?string[]
     * }|null
     */
    private function peek(): ?array
    {
        return $this->stack === [] ? null : end($this->stack);
    }

    /**
     * @return array{
     *     accountIdentifier: ?string,
     *     authenticationProviderName: ?string,
     *     additionalRoles: string[],
     *     exclusiveRoles: ?string[]
     * }
     */
    private function emptyState(): array
    {
        return [
            'accountIdentifier'          => null,
            'authenticationProviderName' => null,
            'additionalRoles'            => [],
            'exclusiveRoles'             => null,
        ];
    }

    /**
     * @param string[] $identifiers
     * @return Role[]
     */
    private function resolveRoles(array $identifiers): array
    {
        $roles = [];
        foreach ($identifiers as $identifier) {
            try {
                $roles[] = $this->policyService->getRole($identifier);
            } catch (NoSuchRoleException) {
                // Role was removed while it was still on the stack — skip
                // silently so a stale session doesn't hard-error on every
                // request.
            }
        }
        return $roles;
    }
}
