require('dotenv').config();
const express = require('express');
const cookieSession = require('cookie-session');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const app = express();
const PORT = process.env.PORT || 3000;

// Configurar CORS para permitir peticiones desde NetSuite
app.use(cors({
    origin: '*', // Permite todas las origenes, puedes restringir a NetSuite específicamente si lo deseas
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
    credentials: true
}));

// Middleware para parsear JSON en el body
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Configurar sesión con cookies
app.use(cookieSession({
    name: 'session',
    keys: ['checkr-redirect-key-2024'],
    maxAge: 10 * 60 * 1000 // 10 minutos
}));

// Función para crear un fingerprint del navegador
function createBrowserFingerprint(req) {
    const userAgent = req.headers['user-agent'] || '';
    const acceptLanguage = req.headers['accept-language'] || '';
    const acceptEncoding = req.headers['accept-encoding'] || '';
    const ip = req.ip || req.connection.remoteAddress || '';

    return `${userAgent}|${acceptLanguage}|${acceptEncoding}|${ip}`;
}

// Función para obtener la URL de redirección según el accountId
function getRedirectUrlByAccountId(accountId) {
    // Buscar en las variables de entorno
    let i = 1;
    while (true) {
        const envAccountId = process.env[`ACCOUNT_ID_${i}`];
        const envAccountUrl = process.env[`ACCOUNT_URL_${i}`];

        if (!envAccountId || !envAccountUrl) {
            break; // No hay más cuentas configuradas
        }

        if (envAccountId.toLowerCase() === accountId.toLowerCase()) {
            return envAccountUrl;
        }

        i++;
    }

    return null; // No se encontró el accountId
}

// Función para convertir objeto a formato form-urlencoded
function toFormUrlEncoded(obj) {
    return Object.keys(obj)
        .map(key => encodeURIComponent(key) + '=' + encodeURIComponent(obj[key]))
        .join('&');
}

// Endpoint POST para obtener token de OAuth
app.post('/oauth/token', async (req, res) => {
    try {
        console.log('[OAUTH/TOKEN] Recibiendo petición...');
        console.log('[OAUTH/TOKEN] Body recibido:', JSON.stringify(req.body, null, 2));

        // Validar que el body tenga los campos requeridos
        const { grant_type, client_id, client_secret, code } = req.body;

        if (!grant_type || !client_id || !client_secret || !code) {
            console.log('[OAUTH/TOKEN] Error: Faltan campos requeridos');
            return res.status(400).json({
                error: 'missing_fields',
                message: 'Se requieren los campos: grant_type, client_id, client_secret, code'
            });
        }

        // Preparar el body para la petición
        const body = {
            grant_type,
            client_id,
            client_secret,
            code
        };

        // Convertir a formato form-urlencoded
        const encodedBody = toFormUrlEncoded(body);

        console.log('[OAUTH/TOKEN] Encoded body:', encodedBody);
        console.log('[OAUTH/TOKEN] Body length:', encodedBody.length);
        console.log('[OAUTH/TOKEN] Haciendo petición a Checkr API...');

        // Hacer la petición POST a la API de Checkr
        const response = await axios.post(
            'https://api.checkr-staging.com/oauth/tokens',
            encodedBody,
            {
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded'
                }
            }
        );

        console.log('[OAUTH/TOKEN] Respuesta exitosa de Checkr API');
        console.log('[OAUTH/TOKEN] Status:', response.status);
        console.log('[OAUTH/TOKEN] Response:', JSON.stringify(response.data, null, 2));

        // Retornar la respuesta de Checkr
        return res.status(response.status).json(response.data);

    } catch (error) {
        console.error('[OAUTH/TOKEN] Error al hacer la petición:', error.message);

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[OAUTH/TOKEN] Status de error:', error.response.status);
            console.error('[OAUTH/TOKEN] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                error: 'checkr_api_error',
                message: error.response.data || error.message,
                status: error.response.status
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint POST para crear un candidato en Checkr
// Este endpoint recibe el token de autenticación desde el header Authorization
app.post('/api/candidates', async (req, res) => {
    try {
        const candidateData = req.body;

        console.log('[CREATE CANDIDATE] Recibiendo petición...');
        console.log('[CREATE CANDIDATE] Input data:', JSON.stringify(candidateData, null, 2));

        // Obtener el token desde el header Authorization de la petición
        const authHeader = req.headers['authorization'];

        if (!authHeader) {
            console.log('[CREATE CANDIDATE] Error: Authorization header no proporcionado');
            return res.status(401).json({
                success: false,
                error: 'missing_authorization',
                message: 'Se requiere el header Authorization con el token'
            });
        }

        // Validar que se haya enviado candidateData
        if (!candidateData || typeof candidateData !== 'object') {
            console.log('[CREATE CANDIDATE] Error: Datos de candidato requeridos');
            return res.status(400).json({
                success: false,
                error: 'missing_candidate_data',
                message: 'Se requieren los datos del candidato'
            });
        }

        // Validar que el email esté presente
        if (!candidateData.email || typeof candidateData.email !== 'string' || candidateData.email.trim() === '') {
            console.log('[CREATE CANDIDATE] Error: Email requerido');
            return res.status(400).json({
                success: false,
                error: 'missing_email',
                message: 'El email del candidato es requerido y debe ser una cadena de texto'
            });
        }

        console.log('[CREATE CANDIDATE] Authorization Header recibido');

        // Construir el body en formato form-urlencoded
        let bodyParts = [];

        Object.keys(candidateData).forEach((key) => {
            const value = candidateData[key];

            // Manejar objeto postal_address anidado
            if (key === 'postal_address' && typeof value === 'object' && value !== null) {
                Object.keys(value).forEach((addressKey) => {
                    if (value[addressKey] !== null && value[addressKey] !== undefined && value[addressKey] !== '') {
                        bodyParts.push(`${encodeURIComponent(`postal_address[${addressKey}]`)}=${encodeURIComponent(value[addressKey])}`);
                    }
                });
            } else if (value !== null && value !== undefined && value !== '') {
                bodyParts.push(`${encodeURIComponent(key)}=${encodeURIComponent(value)}`);
            }
        });

        const body = bodyParts.join('&');

        console.log('[CREATE CANDIDATE] Request body:', body);
        console.log('[CREATE CANDIDATE] Haciendo petición a Checkr API...');

        // Hacer la petición POST a la API de Checkr usando el token recibido
        // AMBIENTE: STAGING
        // Para producción, cambiar a: https://api.checkr.com/v1/candidates
        const response = await axios.post(
            'https://api.checkr-staging.com/v1/candidates',
            body,
            {
                headers: {
                    'Authorization': authHeader,
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'Accept': 'application/json'
                }
            }
        );

        console.log('[CREATE CANDIDATE] Respuesta exitosa de Checkr API');
        console.log('[CREATE CANDIDATE] Status:', response.status);
        console.log('[CREATE CANDIDATE] Response:', JSON.stringify(response.data, null, 2));

        // Retornar la respuesta exitosa
        return res.status(response.status).json({
            success: true,
            data: response.data
        });

    } catch (error) {
        console.error('[CREATE CANDIDATE] Error al hacer la petición:', error.message);

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[CREATE CANDIDATE] Status de error:', error.response.status);
            console.error('[CREATE CANDIDATE] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                success: false,
                error: 'checkr_api_error',
                message: `Error al crear candidato: HTTP ${error.response.status}`,
                details: error.response.data
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint POST para crear una invitación en Checkr
// Este endpoint recibe el token de autenticación desde el header Authorization
app.post('/api/invitations', async (req, res) => {
    try {
        const invitationData = req.body;

        console.log('[CREATE INVITATION] Recibiendo petición...');
        console.log('[CREATE INVITATION] Invitation data:', JSON.stringify(invitationData, null, 2));

        // Obtener el token desde el header Authorization de la petición
        const authHeader = req.headers['authorization'];

        if (!authHeader) {
            console.log('[CREATE INVITATION] Error: Authorization header no proporcionado');
            return res.status(401).json({
                success: false,
                error: 'missing_authorization',
                message: 'Se requiere el header Authorization con el token'
            });
        }

        // Validar que se haya enviado invitationData
        if (!invitationData || typeof invitationData !== 'object') {
            console.log('[CREATE INVITATION] Error: Datos de invitación requeridos');
            return res.status(400).json({
                success: false,
                error: 'missing_invitation_data',
                message: 'Se requieren los datos de la invitación'
            });
        }

        // Validar campos requeridos
        if (!invitationData.package || typeof invitationData.package !== 'string' || invitationData.package.trim() === '') {
            console.log('[CREATE INVITATION] Error: Package requerido');
            return res.status(400).json({
                success: false,
                error: 'missing_package',
                message: 'Se requiere el campo "package" (slug del paquete asociado)'
            });
        }

        if (!invitationData.candidate_id || typeof invitationData.candidate_id !== 'string' || invitationData.candidate_id.trim() === '') {
            console.log('[CREATE INVITATION] Error: candidate_id requerido');
            return res.status(400).json({
                success: false,
                error: 'missing_candidate_id',
                message: 'Se requiere el campo "candidate_id" (ID del candidato)'
            });
        }

        console.log('[CREATE INVITATION] Authorization Header recibido');
        console.log('[CREATE INVITATION] Haciendo petición a Checkr API...');

        // Hacer la petición POST a la API de Checkr usando el token recibido
        // AMBIENTE: STAGING
        // Para producción, cambiar a: https://api.checkr.com/v1/invitations
        const response = await axios.post(
            'https://api.checkr-staging.com/v1/invitations',
            invitationData,
            {
                headers: {
                    'Authorization': authHeader,
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                }
            }
        );

        console.log('[CREATE INVITATION] Respuesta exitosa de Checkr API');
        console.log('[CREATE INVITATION] Status:', response.status);
        console.log('[CREATE INVITATION] Response:', JSON.stringify(response.data, null, 2));

        // Retornar la respuesta exitosa
        return res.status(response.status).json({
            success: true,
            data: response.data
        });

    } catch (error) {
        console.error('[CREATE INVITATION] Error al hacer la petición:', error.message);

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[CREATE INVITATION] Status de error:', error.response.status);
            console.error('[CREATE INVITATION] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                success: false,
                error: 'checkr_api_error',
                message: `Error al crear invitación: HTTP ${error.response.status}`,
                details: error.response.data
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint post para eliminar PII de un candidato
// Este endpoint recibe el token de autenticación desde el header Authorization
app.post('/api/candidates/:id/pii', async (req, res) => {
    try {
        const { id } = req.params;
        const deletionData = req.body;

        console.log('[DELETE CANDIDATE PII] Recibiendo petición...');
        console.log('[DELETE CANDIDATE PII] Candidate ID:', id);
        console.log('[DELETE CANDIDATE PII] Deletion data:', JSON.stringify(deletionData, null, 2));

        // Obtener el token desde el header Authorization de la petición
        const authHeader = req.headers['authorization'];

        if (!authHeader) {
            console.log('[DELETE CANDIDATE PII] Error: Authorization header no proporcionado');
            return res.status(401).json({
                success: false,
                error: 'missing_authorization',
                message: 'Se requiere el header Authorization con el token'
            });
        }

        // Validar que se haya enviado el ID del candidato
        if (!id || id.trim() === '') {
            console.log('[DELETE CANDIDATE PII] Error: ID del candidato requerido');
            return res.status(400).json({
                success: false,
                error: 'missing_candidate_id',
                message: 'Se requiere el ID del candidato'
            });
        }

        // Validar que se haya enviado deletionData
        if (!deletionData || typeof deletionData !== 'object') {
            console.log('[DELETE CANDIDATE PII] Error: Datos de eliminación requeridos');
            return res.status(400).json({
                success: false,
                error: 'missing_deletion_data',
                message: 'Se requieren los datos de eliminación (deletion_contact_email_address, deletion_contact_first_name, deletion_contact_last_name)'
            });
        }

        // Validar campos requeridos
        if (!deletionData.deletion_contact_email_address || !deletionData.deletion_contact_first_name || !deletionData.deletion_contact_last_name) {
            console.log('[DELETE CANDIDATE PII] Error: Campos requeridos faltantes');
            return res.status(400).json({
                success: false,
                error: 'missing_required_fields',
                message: 'Se requieren los campos: deletion_contact_email_address, deletion_contact_first_name, deletion_contact_last_name'
            });
        }

        console.log('[DELETE CANDIDATE PII] Authorization Header recibido');
        console.log('[DELETE CANDIDATE PII] Haciendo petición a Checkr API...');

        // Hacer la petición DELETE a la API de Checkr usando el token recibido
        // AMBIENTE: STAGING
        // Para producción, cambiar a: https://api.checkr.com/v1/candidates/{id}/pii
        const response = await axios.delete(
            `https://api.checkr-staging.com/v1/candidates/${id}/pii`,
            {
                headers: {
                    'Authorization': authHeader,
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                },
                data: deletionData
            }
        );

        console.log('[DELETE CANDIDATE PII] Respuesta exitosa de Checkr API');
        console.log('[DELETE CANDIDATE PII] Status:', response.status);
        console.log('[DELETE CANDIDATE PII] Response:', JSON.stringify(response.data, null, 2));

        // Retornar la respuesta exitosa
        return res.status(response.status).json({
            success: true,
            data: response.data
        });

    } catch (error) {
        console.error('[DELETE CANDIDATE PII] Error al hacer la petición:', error.message);

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[DELETE CANDIDATE PII] Status de error:', error.response.status);
            console.error('[DELETE CANDIDATE PII] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                success: false,
                error: 'checkr_api_error',
                message: `Error al eliminar PII del candidato: HTTP ${error.response.status}`,
                details: error.response.data
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint GET para obtener todos los candidatos de Checkr
// Este endpoint recibe el token de autenticación desde el header Authorization
app.get('/api/candidates', async (req, res) => {
    try {
        console.log('[GET ALL CANDIDATES] Recibiendo petición...');

        // Obtener el token desde el header Authorization de la petición
        const authHeader = req.headers['authorization'];

        if (!authHeader) {
            console.log('[GET ALL CANDIDATES] Error: Authorization header no proporcionado');
            return res.status(401).json({
                success: false,
                error: 'missing_authorization',
                message: 'Se requiere el header Authorization con el token'
            });
        }

        console.log('[GET ALL CANDIDATES] Authorization Header recibido');
        console.log('[GET ALL CANDIDATES] Haciendo petición a Checkr API...');

        // Hacer la petición GET a la API de Checkr usando el token recibido
        // AMBIENTE: STAGING
        // Para producción, cambiar a: https://api.checkr.com/v1/candidates
        const response = await axios.get(
            'https://api.checkr-staging.com/v1/candidates',
            {
                headers: {
                    'Authorization': authHeader,
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'Accept': 'application/json'
                }
            }
        );

        console.log('[GET ALL CANDIDATES] Respuesta exitosa de Checkr API');
        console.log('[GET ALL CANDIDATES] Status:', response.status);
        console.log('[GET ALL CANDIDATES] Response:', JSON.stringify(response.data, null, 2));

        // Retornar la respuesta exitosa
        return res.status(200).json({
            success: true,
            data: response.data
        });

    } catch (error) {
        console.error('[GET ALL CANDIDATES] Error al hacer la petición:', error.message);

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[GET ALL CANDIDATES] Status de error:', error.response.status);
            console.error('[GET ALL CANDIDATES] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                success: false,
                error: 'checkr_api_error',
                message: `Error al obtener candidatos: HTTP ${error.response.status}`,
                details: error.response.data
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint GET para obtener todos los packages de Checkr
// Este endpoint recibe el token de autenticación desde el header Authorization
app.get('/api/packages', async (req, res) => {
    try {
        console.log('[GET CHECKR PACKAGES] Recibiendo petición...');

        // Obtener el token desde el header Authorization de la petición
        const authHeader = req.headers['authorization'];

        if (!authHeader) {
            console.log('[GET CHECKR PACKAGES] Error: Authorization header no proporcionado');
            return res.status(401).json({
                success: false,
                error: 'missing_authorization',
                message: 'Se requiere el header Authorization con el token'
            });
        }

        console.log('[GET CHECKR PACKAGES] Authorization Header recibido');
        console.log('[GET CHECKR PACKAGES] Haciendo petición a Checkr API...');

        // Hacer la petición GET a la API de Checkr usando el token recibido
        // AMBIENTE: STAGING
        // Para producción, cambiar a: https://api.checkr.com/v1/packages
        const response = await axios.get(
            'https://api.checkr-staging.com/v1/packages',
            {
                headers: {
                    'Authorization': authHeader,
                    'Accept': 'application/json'
                }
            }
        );

        console.log('[GET CHECKR PACKAGES] Respuesta exitosa de Checkr API');
        console.log('[GET CHECKR PACKAGES] Status:', response.status);
        console.log('[GET CHECKR PACKAGES] Response:', JSON.stringify(response.data, null, 2));

        // Retornar la respuesta exitosa
        return res.status(200).json({
            success: true,
            data: response.data
        });

    } catch (error) {
        console.error('[GET CHECKR PACKAGES] Error al hacer la petición:', error.message);

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[GET CHECKR PACKAGES] Status de error:', error.response.status);
            console.error('[GET CHECKR PACKAGES] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                success: false,
                error: 'checkr_api_error',
                message: `Error al obtener packages: HTTP ${error.response.status}`,
                details: error.response.data
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint GET para obtener packages de un nodo por su custom_id
// Este endpoint recibe el token de autenticación desde el header Authorization
app.get('/api/packages/nodes', async (req, res) => {
    try {
        console.log('[GET PACKAGES BY NODE] Recibiendo petición...');

        // Obtener el token desde el header Authorization de la petición
        const authHeader = req.headers['authorization'];

        if (!authHeader) {
            console.log('[GET PACKAGES BY NODE] Error: Authorization header no proporcionado');
            return res.status(401).json({
                success: false,
                error: 'missing_authorization',
                message: 'Se requiere el header Authorization con el token'
            });
        }

        console.log('[GET PACKAGES BY NODE] Authorization Header recibido');

        // Obtener el parámetro include desde query params (ej: ?include=packages)
        const includeParam = req.query.include;

        // Construir la URL con el parámetro include si está presente
        let url = 'https://api.checkr-staging.com/v1/packages';
        if (includeParam) {
            url += `?include=${includeParam}`;
        }

        console.log('[GET PACKAGES BY NODE] Haciendo petición a Checkr API...');
        console.log('[GET PACKAGES BY NODE] URL:', url);

        // Hacer la petición GET a la API de Checkr usando el token recibido
        // AMBIENTE: STAGING
        // Para producción, cambiar a: https://api.checkr.com/v1/packages
        const response = await axios.get(url, {
            headers: {
                'Authorization': authHeader,
                'Accept': 'application/json'
            }
        });

        console.log('[GET PACKAGES BY NODE] Respuesta exitosa de Checkr API');
        console.log('[GET PACKAGES BY NODE] Status:', response.status);
        console.log('[GET PACKAGES BY NODE] Response:', JSON.stringify(response.data, null, 2));

        // Retornar la respuesta exitosa
        return res.status(200).json({
            success: true,
            data: response.data
        });

    } catch (error) {
        console.error('[GET PACKAGES BY NODE] Error al hacer la petición:', error.message);

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[GET PACKAGES BY NODE] Status de error:', error.response.status);
            console.error('[GET PACKAGES BY NODE] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                success: false,
                error: 'checkr_api_error',
                message: `Error al obtener packages: HTTP ${error.response.status}`,
                details: error.response.data
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint POST para guardar o actualizar un token por accountId
// Este endpoint recibe accountId en el body y el token en el header Authorization
app.post('/api/saveToken', async (req, res) => {
    try {
        console.log('[SAVE TOKEN] Recibiendo petición para guardar token...');
        console.log('[SAVE TOKEN] Body recibido:', JSON.stringify(req.body, null, 2));

        // Obtener el accountId del body
        const { accountId } = req.body;

        if (!accountId || accountId.trim() === '') {
            console.log('[SAVE TOKEN] Error: accountId no proporcionado');
            return res.status(400).json({
                success: false,
                error: 'missing_account_id',
                message: 'Se requiere el campo accountId en el body'
            });
        }

        // Obtener el token desde el header Authorization
        const authHeader = req.headers['authorization'];

        if (!authHeader) {
            console.log('[SAVE TOKEN] Error: Authorization header no proporcionado');
            return res.status(401).json({
                success: false,
                error: 'missing_authorization',
                message: 'Se requiere el header Authorization con el token'
            });
        }

        // Extraer el token del header (puede venir como "Basic token" o solo "token")
        let token = authHeader;
        if (authHeader.startsWith('Basic ')) {
            token = authHeader.substring(6); // Remover "Basic " del inicio
        }

        console.log('[SAVE TOKEN] AccountId:', accountId);
        console.log('[SAVE TOKEN] Token recibido (oculto)');

        // Leer el archivo de tokens
        const tokensPath = path.join(__dirname, 'tokens.json');
        let tokens = [];

        if (fs.existsSync(tokensPath)) {
            const tokensData = fs.readFileSync(tokensPath, 'utf8');
            tokens = JSON.parse(tokensData);
        }

        // Buscar si ya existe un token para este accountId
        const existingIndex = tokens.findIndex(t => t.accountId === accountId);

        if (existingIndex >= 0) {
            // Actualizar token existente
            tokens[existingIndex].token = token;
            tokens[existingIndex].updatedAt = new Date().toISOString();
            console.log('[SAVE TOKEN] Token actualizado para accountId:', accountId);
        } else {
            // Agregar nuevo token
            tokens.push({
                accountId: accountId,
                token: token,
                createdAt: new Date().toISOString(),
                updatedAt: new Date().toISOString()
            });
            console.log('[SAVE TOKEN] Nuevo token guardado para accountId:', accountId);
        }

        // Guardar el archivo actualizado
        fs.writeFileSync(tokensPath, JSON.stringify(tokens, null, 2), 'utf8');

        console.log('[SAVE TOKEN] Token guardado exitosamente');
        console.log('[SAVE TOKEN] Total de tokens almacenados:', tokens.length);

        return res.status(200).json({
            success: true,
            message: 'Token guardado exitosamente',
            accountId: accountId
        });

    } catch (error) {
        console.error('[SAVE TOKEN] Error al guardar token:', error.message);

        if (error instanceof SyntaxError) {
            console.error('[SAVE TOKEN] Error al parsear tokens.json');
            return res.status(500).json({
                success: false,
                error: 'tokens_parse_error',
                message: 'Error al parsear el archivo de tokens'
            });
        }

        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint GET para obtener información de la cuenta de Checkr
// Este endpoint recibe el token de autenticación desde el header Authorization
app.get('/api/account', async (req, res) => {
    try {
        console.log('[GET ACCOUNT INFO] Recibiendo petición...');
        console.log('[GET ACCOUNT INFO] Obteniendo información de la cuenta desde Checkr API');

        // Obtener el token desde el header Authorization de la petición
        const authHeader = req.headers['authorization'];

        if (!authHeader) {
            console.log('[GET ACCOUNT INFO] Error: Authorization header no proporcionado');
            return res.status(401).json({
                success: false,
                error: 'missing_authorization',
                message: 'Se requiere el header Authorization con el token'
            });
        }

        // Validar que el token no esté vacío
        // El formato del header es "Basic <token>:" (Base64)
        if (!authHeader || authHeader.trim() === '') {
            console.log('[GET ACCOUNT INFO] Error: Token no configurado');
            return res.status(401).json({
                success: false,
                error: 'token_not_configured',
                message: 'Token no configurado. Por favor complete el proceso de autorización OAuth primero.'
            });
        }

        console.log('[GET ACCOUNT INFO] Authorization Header recibido');
        console.log('[GET ACCOUNT INFO] Haciendo petición a Checkr API...');

        // Hacer la petición GET a la API de Checkr usando el token recibido
        // AMBIENTE: STAGING
        // Para producción, cambiar a: https://api.checkr.com/v1/account
        const response = await axios.get(
            'https://api.checkr-staging.com/v1/account',
            {
                headers: {
                    'Authorization': authHeader,
                    'Accept': 'application/json'
                }
            }
        );

        console.log('[GET ACCOUNT INFO] Respuesta exitosa de Checkr API');
        console.log('[GET ACCOUNT INFO] Status:', response.status);
        console.log('[GET ACCOUNT INFO] Response:', JSON.stringify(response.data, null, 2));

        // Retornar la respuesta exitosa
        return res.status(200).json({
            success: true,
            data: response.data
        });

    } catch (error) {
        console.error('[GET ACCOUNT INFO] Error al hacer la petición:', error.message);

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[GET ACCOUNT INFO] Status de error:', error.response.status);
            console.error('[GET ACCOUNT INFO] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                success: false,
                error: 'checkr_api_error',
                message: `Error al obtener información de la cuenta: HTTP ${error.response.status}`,
                details: error.response.data
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint DELETE para eliminar una invitación en Checkr
// Este endpoint recibe el token de autenticación desde el header Authorization
// Parámetros:
//   - :invitationId (path parameter) - ID de la invitación a eliminar
app.delete('/api/invitations/:invitationId', async (req, res) => {
    try {
        const { invitationId } = req.params;

        console.log('[DELETE INVITATION] Recibiendo petición...');
        console.log('[DELETE INVITATION] Invitation ID:', invitationId);

        // Obtener el token desde el header Authorization de la petición
        const authHeader = req.headers['authorization'];

        if (!authHeader) {
            console.log('[DELETE INVITATION] Error: Authorization header no proporcionado');
            return res.status(401).json({
                success: false,
                error: 'missing_authorization',
                message: 'Se requiere el header Authorization con el token'
            });
        }

        // Validar que el invitationId esté presente y no esté vacío
        if (!invitationId || invitationId.trim() === '') {
            console.log('[DELETE INVITATION] Error: Invitation ID requerido');
            return res.status(400).json({
                success: false,
                error: 'missing_invitation_id',
                message: 'Se requiere el ID de la invitación'
            });
        }

        console.log('[DELETE INVITATION] Authorization Header recibido');
        console.log('[DELETE INVITATION] Haciendo petición a Checkr API...');

        // Hacer la petición DELETE a la API de Checkr usando el token recibido
        // AMBIENTE: STAGING
        // Para producción, cambiar a: https://api.checkr.com/v1/invitations/{invitation_id}
        const response = await axios.delete(
            `https://api.checkr-staging.com/v1/invitations/${invitationId}`,
            {
                headers: {
                    'Authorization': authHeader,
                    'Accept': 'application/json'
                }
            }
        );

        console.log('[DELETE INVITATION] Respuesta exitosa de Checkr API');
        console.log('[DELETE INVITATION] Status:', response.status);
        console.log('[DELETE INVITATION] Response:', JSON.stringify(response.data, null, 2));

        // Retornar la respuesta exitosa
        // Checkr puede retornar 200 o 204 (No Content) para eliminaciones exitosas
        return res.status(response.status).json({
            success: true,
            data: response.data || { message: 'Invitation deleted successfully' }
        });

    } catch (error) {
        console.error('[DELETE INVITATION] Error al hacer la petición:', error.message);

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[DELETE INVITATION] Status de error:', error.response.status);
            console.error('[DELETE INVITATION] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                success: false,
                error: 'checkr_api_error',
                message: `Error al eliminar invitación: HTTP ${error.response.status}`,
                details: error.response.data
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint GET para obtener invitaciones de un candidato en Checkr
// Este endpoint recibe el token de autenticación desde el header Authorization
// Parámetros:
//   - candidate_id (query parameter requerido) - ID del candidato para filtrar invitaciones
app.get('/api/invitations', async (req, res) => {
    try {
        const candidateId = req.query.candidate_id;

        console.log('[GET INVITATIONS] Recibiendo petición...');
        console.log('[GET INVITATIONS] Candidate ID:', candidateId);

        // Obtener el token desde el header Authorization de la petición
        const authHeader = req.headers['authorization'];

        if (!authHeader) {
            console.log('[GET INVITATIONS] Error: Authorization header no proporcionado');
            return res.status(401).json({
                success: false,
                error: 'missing_authorization',
                message: 'Se requiere el header Authorization con el token'
            });
        }

        // Validar que el candidateId esté presente y no esté vacío
        if (!candidateId || candidateId.trim() === '') {
            console.log('[GET INVITATIONS] Error: Candidate ID requerido');
            return res.status(400).json({
                success: false,
                error: 'missing_candidate_id',
                message: 'Se requiere el parámetro candidate_id (?candidate_id=xxx)'
            });
        }

        console.log('[GET INVITATIONS] Authorization Header recibido');

        // Construir la URL con el parámetro candidate_id
        const url = `https://api.checkr-staging.com/v1/invitations?candidate_id=${encodeURIComponent(candidateId)}`;

        console.log('[GET INVITATIONS] URL de petición:', url);
        console.log('[GET INVITATIONS] Haciendo petición a Checkr API...');

        // Hacer la petición GET a la API de Checkr usando el token recibido
        // AMBIENTE: STAGING
        // Para producción, cambiar a: https://api.checkr.com/v1/invitations?candidate_id={candidate_id}
        const response = await axios.get(url, {
            headers: {
                'Authorization': authHeader,
                'Accept': 'application/json'
            }
        });

        console.log('[GET INVITATIONS] Respuesta exitosa de Checkr API');
        console.log('[GET INVITATIONS] Status:', response.status);
        console.log('[GET INVITATIONS] Response:', JSON.stringify(response.data, null, 2));

        // Retornar la respuesta exitosa
        return res.status(200).json({
            success: true,
            data: response.data
        });

    } catch (error) {
        console.error('[GET INVITATIONS] Error al hacer la petición:', error.message);

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[GET INVITATIONS] Status de error:', error.response.status);
            console.error('[GET INVITATIONS] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                success: false,
                error: 'checkr_api_error',
                message: `Error al obtener invitaciones: HTTP ${error.response.status}`,
                details: error.response.data
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint GET para obtener un reporte de Checkr
// Este endpoint recibe el token de autenticación desde el header Authorization
// Parámetros:
//   - :reportId (path parameter) - ID del reporte a consultar
//   - include (query parameter opcional) - Recursos adicionales a incluir en la respuesta
app.get('/api/reports/:reportId', async (req, res) => {
    try {
        const { reportId } = req.params;
        const include = req.query.include;

        console.log('[GET REPORT] Recibiendo petición...');
        console.log('[GET REPORT] Report ID:', reportId);
        console.log('[GET REPORT] Include:', include || 'none');

        // Obtener el token desde el header Authorization de la petición
        const authHeader = req.headers['authorization'];

        if (!authHeader) {
            console.log('[GET REPORT] Error: Authorization header no proporcionado');
            return res.status(401).json({
                success: false,
                error: 'missing_authorization',
                message: 'Se requiere el header Authorization con el token'
            });
        }

        // Validar que el reportId esté presente y no esté vacío
        if (!reportId || reportId.trim() === '') {
            console.log('[GET REPORT] Error: Report ID requerido');
            return res.status(400).json({
                success: false,
                error: 'missing_report_id',
                message: 'Se requiere el ID del reporte'
            });
        }

        console.log('[GET REPORT] Authorization Header recibido');

        // Construir la URL con el parámetro include opcional
        let url = `https://api.checkr-staging.com/v1/reports/${reportId}`;
        if (include && include.trim() !== '') {
            url += `?include=${encodeURIComponent(include)}`;
        }

        console.log('[GET REPORT] URL de petición:', url);
        console.log('[GET REPORT] Haciendo petición a Checkr API...');

        // Hacer la petición GET a la API de Checkr usando el token recibido
        // AMBIENTE: STAGING
        // Para producción, cambiar a: https://api.checkr.com/v1/reports/{id}
        const response = await axios.get(url, {
            headers: {
                'Authorization': authHeader,
                'Accept': 'application/json'
            }
        });

        console.log('[GET REPORT] Respuesta exitosa de Checkr API');
        console.log('[GET REPORT] Status:', response.status);
        console.log('[GET REPORT] Response:', JSON.stringify(response.data, null, 2));

        // Retornar la respuesta exitosa
        return res.status(200).json({
            success: true,
            data: response.data
        });

    } catch (error) {
        console.error('[GET REPORT] Error al hacer la petición:', error.message);

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[GET REPORT] Status de error:', error.response.status);
            console.error('[GET REPORT] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                success: false,
                error: 'checkr_api_error',
                message: `Error al obtener el reporte: HTTP ${error.response.status}`,
                details: error.response.data
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Endpoint POST para obtener un session token de Checkr
// Este endpoint recibe accountId por query parameter y busca el token correspondiente en tokens.json
app.post('/api/getTokenSession', async (req, res) => {
    try {
        console.log('[GET TOKEN SESSION] Recibiendo petición...');
        console.log('[GET TOKEN SESSION] Query params:', JSON.stringify(req.query, null, 2));

        // Obtener el accountId desde query parameter
        const accountId = req.query.accountId;

        if (!accountId || accountId.trim() === '') {
            console.log('[GET TOKEN SESSION] Error: accountId no proporcionado');
            return res.status(400).json({
                success: false,
                error: 'missing_account_id',
                message: 'Se requiere el parámetro accountId (?accountId=xxx)'
            });
        }

        console.log('[GET TOKEN SESSION] AccountId recibido:', accountId);

        // Leer el archivo de tokens
        const tokensPath = path.join(__dirname, 'tokens.json');

        if (!fs.existsSync(tokensPath)) {
            console.log('[GET TOKEN SESSION] Error: Archivo tokens.json no encontrado');
            return res.status(500).json({
                success: false,
                error: 'tokens_file_not_found',
                message: 'Archivo de tokens no encontrado. Use /api/saveToken primero.'
            });
        }

        const tokensData = fs.readFileSync(tokensPath, 'utf8');
        const tokens = JSON.parse(tokensData);

        // Buscar el token para este accountId
        const tokenEntry = tokens.find(t => t.accountId === accountId);

        if (!tokenEntry) {
            console.log('[GET TOKEN SESSION] Error: Token no encontrado para accountId:', accountId);
            return res.status(404).json({
                success: false,
                error: 'token_not_found',
                message: `No se encontró un token para el accountId: ${accountId}. Use /api/saveToken primero.`
            });
        }

        console.log('[GET TOKEN SESSION] Token encontrado para accountId:', accountId);

        // Construir el authHeader
        // El token guardado puede estar en dos formatos:
        // 1. Ya en Base64: "OGEyYzUyNDkwOTY3YWY2NjkyOWNiYzFhZGQ5ZmJiOTVhMTc3ODZlYzo="
        // 2. Token plano: "8a2c52490967af66929cbc1add9fbb95a17786ec"

        let authHeader;

        // Si el token ya tiene "Basic ", usarlo directamente
        if (tokenEntry.token.startsWith('Basic ')) {
            authHeader = tokenEntry.token;
            console.log('[GET TOKEN SESSION] Token ya tiene prefijo Basic');
        }
        // Si parece ser Base64 (contiene mayúsculas, minúsculas y termina en =)
        else if (/^[A-Za-z0-9+/]+=*$/.test(tokenEntry.token) && tokenEntry.token.length > 40) {
            authHeader = `Basic ${tokenEntry.token}`;
            console.log('[GET TOKEN SESSION] Token parece ser Base64, agregando prefijo Basic');
        }
        // Si es un token plano (hexadecimal), convertirlo a Base64
        else {
            // Formato requerido por Checkr: "token:" en Base64
            const authString = tokenEntry.token + ':';
            const base64Token = Buffer.from(authString).toString('base64');
            authHeader = `Basic ${base64Token}`;
            console.log('[GET TOKEN SESSION] Token plano detectado, convirtiendo a Base64');
            console.log('[GET TOKEN SESSION] Auth string:', authString);
            console.log('[GET TOKEN SESSION] Base64 generado:', base64Token);
        }

        console.log('[GET TOKEN SESSION] Authorization Header construido');
        console.log('[GET TOKEN SESSION] Auth Header (primeros 30 caracteres):', authHeader.substring(0, 30) + '...');
        console.log('[GET TOKEN SESSION] Haciendo petición a Checkr API para obtener session token...');

        // Hacer la petición POST a la API de Checkr para obtener el session token
        // AMBIENTE: STAGING
        // Para producción, cambiar a: https://api.checkr.com/web_sdk/session_tokens
        const response = await axios.post(
            'https://api.checkr-staging.com/v1/web_sdk/session_tokens',
            {
                scopes: ["order"]
            },
            {
                headers: {
                    'Authorization': authHeader,
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                }
            }
        );

        console.log('[GET TOKEN SESSION] Respuesta exitosa de Checkr API');
        console.log('[GET TOKEN SESSION] Status:', response.status);
        console.log('[GET TOKEN SESSION] Response:', JSON.stringify(response.data, null, 2));

        // Retornar solo el token (formato que espera Checkr embed)
        return res.status(200).json({
            token: response.data.token
        });

    } catch (error) {
        console.error('[GET TOKEN SESSION] Error al hacer la petición:', error.message);

        // Si es un error al parsear el archivo de tokens
        if (error instanceof SyntaxError) {
            console.error('[GET TOKEN SESSION] Error al parsear tokens.json');
            return res.status(500).json({
                success: false,
                error: 'tokens_parse_error',
                message: 'Error al parsear el archivo de tokens'
            });
        }

        // Si es un error de Axios con respuesta del servidor
        if (error.response) {
            console.error('[GET TOKEN SESSION] Status de error:', error.response.status);
            console.error('[GET TOKEN SESSION] Data de error:', JSON.stringify(error.response.data, null, 2));

            return res.status(error.response.status).json({
                success: false,
                error: 'checkr_api_error',
                message: `Error al obtener session token: HTTP ${error.response.status}`,
                details: error.response.data
            });
        }

        // Error de conexión u otro tipo de error
        return res.status(500).json({
            success: false,
            error: 'internal_error',
            message: error.message
        });
    }
});

// Ruta inicial: /auth?accountId=XXXXX
app.get('/auth', (req, res) => {
    const accountId = req.query.accountId;

    // Validar que el parámetro 'accountId' esté presente
    if (!accountId) {
        return res.status(400).send('Error: El parámetro "accountId" es requerido');
    }

    // Validar que el accountId exista en el .env
    const redirectUrl = getRedirectUrlByAccountId(accountId);
    if (!redirectUrl) {
        return res.status(404).send(`Error: No se encontró configuración para el accountId "${accountId}"`);
    }

    // Crear fingerprint del navegador y guardar en sesión
    const browserFingerprint = createBrowserFingerprint(req);
    req.session.browserFingerprint = browserFingerprint;
    req.session.accountId = accountId;

    console.log(`[AUTH] AccountId: ${accountId}`);
    console.log(`[AUTH] Browser Fingerprint: ${browserFingerprint}`);
    console.log(`[AUTH] Redirigiendo a Checkr...`);

    // Redirigir a Checkr
    const checkrUrl = 'https://partners.checkrhq-staging.net/authorize/0cb8eeac07b2a9fa49e67c34/signin';
    res.redirect(checkrUrl);
});

// Ruta callback: /?code=XXXXX (después de Checkr)
app.get('/', (req, res) => {
    const code = req.query.code;

    // Validar que el parámetro 'code' esté presente
    if (!code) {
        return res.status(400).send('Error: El parámetro "code" es requerido');
    }

    // Validar que exista una sesión
    if (!req.session.browserFingerprint || !req.session.accountId) {
        return res.status(403).send('Error: Sesión no válida. Por favor, inicia el proceso desde /auth?accountId=XXXXX');
    }

    // Validar que sea el mismo navegador
    const currentFingerprint = createBrowserFingerprint(req);
    if (currentFingerprint !== req.session.browserFingerprint) {
        console.log(`[CALLBACK] Error de validación de navegador`);
        console.log(`[CALLBACK] Fingerprint esperado: ${req.session.browserFingerprint}`);
        console.log(`[CALLBACK] Fingerprint recibido: ${currentFingerprint}`);
        return res.status(403).send('Error: El navegador no coincide con el que inició la sesión');
    }

    // Obtener el accountId de la sesión
    const accountId = req.session.accountId;

    // Buscar la URL de redirección en el .env
    const baseUrl = getRedirectUrlByAccountId(accountId);
    if (!baseUrl) {
        return res.status(404).send(`Error: No se encontró configuración para el accountId "${accountId}"`);
    }

    // Construir la URL completa agregando el parámetro 'code'
    const finalRedirectUrl = `${baseUrl}&code=${encodeURIComponent(code)}`;

    console.log(`[CALLBACK] AccountId: ${accountId}`);
    console.log(`[CALLBACK] Browser Fingerprint validado: ${currentFingerprint}`);
    console.log(`[CALLBACK] Redirigiendo a: ${finalRedirectUrl}`);

    // Limpiar la sesión
    req.session = null;

    // Redireccionar a NetSuite
    res.redirect(finalRedirectUrl);
});

app.listen(PORT, () => {
    console.log(`Servidor escuchando en http://localhost:${PORT}`);
    console.log(`\nFlujo de uso:`);
    console.log(`1. Inicia en: http://localhost:${PORT}/auth?accountId=XXXXX`);
    console.log(`2. Se redirige a Checkr para autorización`);
    console.log(`3. Checkr redirige de vuelta con el code`);
    console.log(`4. Se valida el navegador y se redirige a NetSuite`);
    console.log(`\nCuentas configuradas:`);

    let i = 1;
    while (true) {
        const accountId = process.env[`ACCOUNT_ID_${i}`];
        const accountUrl = process.env[`ACCOUNT_URL_${i}`];

        if (!accountId || !accountUrl) break;

        console.log(`  - ${accountId}`);
        i++;
    }
});
