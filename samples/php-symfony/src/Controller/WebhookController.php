<?php

declare(strict_types=1);

namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Delivery of a test event to a webhook.
 *
 * Intentionally vulnerable, see cases/url-filter-guard.
 */
class WebhookController extends AbstractController
{
    public function __construct(
        private readonly HttpClientInterface $httpClient,
    ) {
    }

    #[Route('/webhooks/test', name: 'webhook_test', methods: ['POST'])]
    public function test(Request $request): JsonResponse
    {
        $url = $request->query->getString('url');

        // VULN: the filter checks the syntax of the URL and not its host, so http://169.254.169.254/ passes.
        if (false === filter_var($url, FILTER_VALIDATE_URL)) {
            return $this->json(['status' => 'rejected'], Response::HTTP_BAD_REQUEST);
        }

        $response = $this->httpClient->request('POST', $url, ['json' => ['event' => 'test']]);

        return $this->json(['status' => $response->getStatusCode()]);
    }
}
