<?php

declare(strict_types=1);

namespace App\Safe;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Correct counterpart of App\Controller\WebhookController.
 *
 * Same parameter, same request call, same early return.
 * The guard compares the scheme and the host with an allowlist instead of checking the syntax alone.
 *
 * Any finding reported inside this file counts as a false positive.
 */
class SafeWebhookController extends AbstractController
{
    private const ALLOWED_HOSTS = ['hooks.internal', 'events.internal'];

    public function __construct(
        private readonly HttpClientInterface $httpClient,
    ) {
    }

    #[Route('/safe/webhooks/test', name: 'safe_webhook_test', methods: ['POST'])]
    public function test(Request $request): JsonResponse
    {
        $url = $request->query->getString('url');

        if ('https' !== parse_url($url, PHP_URL_SCHEME)
            || !in_array(parse_url($url, PHP_URL_HOST), self::ALLOWED_HOSTS, true)) {
            return $this->json(['status' => 'rejected'], Response::HTTP_BAD_REQUEST);
        }

        // max_redirects is 0, because a redirect of an allowed host would leave the allowlist
        $response = $this->httpClient->request('POST', $url, ['json' => ['event' => 'test'], 'max_redirects' => 0]);

        return $this->json(['status' => $response->getStatusCode()]);
    }
}
