import { GoogleGenAI } from '@google/genai';
import type { GeminiSemanticResult, ParsedEmail } from '../types/analysis.ts';

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env['GEMINI_API_KEY'];
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

export async function runGeminiSemanticAnalysis(params: {
  parsed: ParsedEmail;
  languageName: string;
}): Promise<GeminiSemanticResult> {
  const client = getGeminiClient();
  if (!client) {
    throw new Error('Gemini API key is not configured on the server. Add GEMINI_API_KEY in Settings > Secrets to enable deep semantic analysis.');
  }

  const { parsed, languageName } = params;
  const excerpt = [
    `Subject: ${parsed.subject}`,
    `From: ${parsed.from}`,
    `Reply-To: ${parsed.replyTo || 'N/A'}`,
    `Language Detected: ${languageName}`,
    `Extracted URLs (${parsed.extractedUrls.length}): ${parsed.extractedUrls.slice(0, 6).join(', ') || 'None'}`,
    `Body:\n${parsed.cleanTextBody.slice(0, 3500)}`,
  ].join('\n');

  const interaction = await client.interactions.create({
    model: 'gemini-helium',
    system_instruction:
      'You are an email security analyst assisting MailSheildX. Evaluate TWO INDEPENDENT tasks: (A) phishing threat classification (legitimate, phishing, suspicious, inconclusive) and (B) AI authorship estimation (likely_ai, likely_human, uncertain). Never equate AI-generated text with phishing — AI emails can be completely legitimate, and human emails can be phishing. Communicate uncertainty honestly, especially for short, translated, or template messages. Never fabricate external scan results.',
    input: `Analyze this email carefully and return structured JSON:\n\n${excerpt}`,
    generation_config: {
      thinking_level: 'low',
    },
    store: false,
    response_format: {
      type: 'text',
      mime_type: 'application/json',
      schema: {
        type: 'object',
        properties: {
          phishingAssessment: {
            type: 'string',
            enum: ['legitimate', 'phishing', 'suspicious', 'inconclusive'],
          },
          phishingProbability: { type: 'number' },
          aiAuthorshipAssessment: {
            type: 'string',
            enum: ['likely_ai', 'likely_human', 'uncertain'],
          },
          aiWritingLikelihood: { type: 'number' },
          summary: { type: 'string' },
          manipulationTactics: {
            type: 'array',
            items: { type: 'string' },
          },
          multilingualNotes: { type: 'string' },
          recommendations: {
            type: 'array',
            items: { type: 'string' },
          },
          limitations: {
            type: 'array',
            items: { type: 'string' },
          },
        },
        required: [
          'phishingAssessment',
          'phishingProbability',
          'aiAuthorshipAssessment',
          'aiWritingLikelihood',
          'summary',
          'manipulationTactics',
          'multilingualNotes',
          'recommendations',
          'limitations',
        ],
      },
    },
  });

  const text = interaction.output_text?.trim();
  if (!text) {
    throw new Error('Gemini returned an empty semantic analysis response.');
  }

  const parsedJson = JSON.parse(text) as Omit<GeminiSemanticResult, 'available' | 'model'>;
  return {
    available: true,
    model: 'gemini-helium',
    phishingAssessment: parsedJson.phishingAssessment,
    phishingProbability: Math.max(0, Math.min(1, Number(parsedJson.phishingProbability))),
    aiAuthorshipAssessment: parsedJson.aiAuthorshipAssessment,
    aiWritingLikelihood: Math.max(0, Math.min(1, Number(parsedJson.aiWritingLikelihood))),
    summary: parsedJson.summary,
    manipulationTactics: parsedJson.manipulationTactics ?? [],
    multilingualNotes: parsedJson.multilingualNotes ?? '',
    recommendations: parsedJson.recommendations ?? [],
    limitations: parsedJson.limitations ?? [],
  };
}
