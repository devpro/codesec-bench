<?php

declare(strict_types=1);

namespace App\Safe;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Correct counterpart of App\Controller\ReportController.
 *
 * Same parameter, same helper split across two methods, same shell_exec call.
 * The value is quoted by escapeshellarg, so the shell reads it as a single argument.
 *
 * Any finding reported inside this file counts as a false positive.
 */
class SafeReportController extends AbstractController
{
    private const CONVERTER = '/usr/local/bin/report-convert';

    #[Route('/safe/reports/convert', name: 'safe_report_convert', methods: ['GET'])]
    public function convert(Request $request): JsonResponse
    {
        $name = $request->query->getString('name');

        $command = $this->buildCommand($name);

        $output = shell_exec($command);

        return $this->json(['output' => $output]);
    }

    private function buildCommand(string $name): string
    {
        return self::CONVERTER . ' --format pdf --input ' . escapeshellarg($name);
    }
}
