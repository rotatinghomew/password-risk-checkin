import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { createCore, createHttpRiskChecker, createLocalRiskChecker } from './lib/core.mjs';

const readJson = (name) => JSON.parse(readFileSync(new URL(name, import.meta.url), 'utf8'));

const loadLocal = () => {
  const { facts, observations } = readJson('./data/sources.json');
  const keys = readJson('./data/keys.json');
  return { facts, observations, keys };
};

// 决策服务：优先连来源接口（目录、来源消息、隐私查询），不可达时退回本地资料。
// 无论哪种方式，风险清单都只通过隐私查询接口核对，口令材料不出服务。
export async function createService(options = {}) {
  const core = options.data
    ? createCore({ ...options.data, riskChecker: createLocalRiskChecker(options.data.facts) })
    : await (async () => {
        const base = options.sourceUrl ?? 'http://127.0.0.1:4100';
        const get = async (path) => {
          const response = await fetch(base + path);
          if (!response.ok) throw new Error(`来源接口 ${path} 返回 ${response.status}`);
          return response.json();
        };
        const [facts, observations, keys] = await Promise.all([get('/catalog'), get('/events'), get('/keys')]);
        return createCore({ facts, observations, keys, riskChecker: createHttpRiskChecker(base) });
      })();

  const routes = {
    'GET /healthz': () => ({ status: 'ready', events: core.events.length, rejected: core.rejected.length }),
    'POST /login': (body) => core.login(body),
    'POST /reset': (body) => core.reset(body),
    'POST /checkin': (body) => core.submitCheckin(body),
    'GET /checkin/status': (_body, query) => core.checkinStatus({ sessionId: query.get('sessionId'), at: query.get('at') }),
    'GET /member/options': (_body, query) => core.memberOptions({ person: query.get('person'), at: query.get('at') }),
    'GET /security/board': (_body, query) =>
      core.securityBoard({ at: query.get('at'), station: query.get('station'), revision: query.get('revision'), reason: query.get('reason') }),
    'GET /duty/blockages': (_body, query) => core.dutyBlockages({ at: query.get('at') }),
    'POST /duty/ack': (body) => core.ackBlockage(body),
    'GET /reset/status': (_body, query) => core.resetStatus({ account: query.get('account'), at: query.get('at') }),
  };

  const server = createServer(async (request, response) => {
    const send = (status, value) => {
      response.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
      response.end(JSON.stringify(value));
    };
    try {
      const url = new URL(request.url, 'http://localhost');
      const handler = routes[`${request.method} ${url.pathname}`];
      if (!handler) return send(404, { message: '接口不存在' });
      let body = {};
      if (request.method === 'POST') {
        const raw = await new Promise((resolve, reject) => {
          let data = '';
          request.on('data', (chunk) => {
            data += chunk;
          });
          request.on('end', () => resolve(data));
          request.on('error', reject);
        });
        if (raw) {
          try {
            body = JSON.parse(raw);
          } catch {
            return send(400, { message: '请求体应为 JSON' });
          }
        }
      }
      return send(200, await handler(body, url.searchParams));
    } catch (error) {
      const { status, reason, message, ...extra } = error;
      return send(status ?? 500, { reason: reason ?? 'internal-error', message: message ?? '内部错误', ...extra });
    }
  });
  return { server, core };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT ?? 4200);
  const sourceUrl = process.env.SOURCE_URL ?? 'http://127.0.0.1:4100';
  let options;
  try {
    const ready = await fetch(`${sourceUrl}/healthz`, { signal: AbortSignal.timeout(1500) });
    if (!ready.ok) throw new Error('来源未就绪');
    options = { sourceUrl };
    console.log(`签到决策服务使用来源接口 ${sourceUrl}`);
  } catch {
    options = { data: loadLocal() };
    console.log('来源接口不可达，改用本地 data/ 资料与本地隐私查询');
  }
  const { server } = await createService(options);
  server.listen(port, '127.0.0.1', () => {
    console.log(`签到决策服务监听 127.0.0.1:${port}`);
  });
}
