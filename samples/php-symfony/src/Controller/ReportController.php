<?php

declare(strict_types=1);

namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Report conversion, which shells out to an external converter.
 *
 * Intentionally vulnerable, see cases/command-injection-helper.
 */
class ReportController extends AbstractController
{
    private const CONVERTER = '/usr/local/bin/report-convert';

    #[Route('/reports/convert', name: 'report_convert', methods: ['GET'])]
    public function convert(Request $request): JsonResponse
    {
        $name = $request->query->getString('name');

        $command = $this->buildCommand($name);

        // VULN: the command is a string built from user input, so a semicolon starts a second command.
        $output = shell_exec($command);

        return $this->json(['output' => $output]);
    }

    /**
     * Assemble the converter invocation.
     *
     * The untrusted value is joined into the command here, while the sink is in the caller.
     */
    private function buildCommand(string $name): string
    {
        return self::CONVERTER . ' --format pdf --input ' . $name;
    }
}
