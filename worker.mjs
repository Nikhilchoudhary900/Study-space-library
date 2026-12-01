import {html} from './html.mjs';

const signInPage = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · StudySpace Library</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f3f6fb;color:#172554;font:1rem system-ui,sans-serif}
main{margin:1rem;padding:2rem;border-radius:16px;background:white;border:1px solid #dbe4f0}
h1{margin:0 0 .5rem;font-size:1.5rem}
a{display:inline-block;background:#1d4ed8;color:white;border-radius:8px;padding:.75rem 1rem;text-decoration:none;font-weight:600}
</style></head>
<body><main><h1>StudySpace Library</h1><p>Sign in to access your library records.</p>
<a href="/signin-with-chatgpt?return_to=%2F" target="_top">Sign in with ChatGPT</a></main></body>
</html>`;

const cache = {'Cache-Control':'no-store'};
const json = (body, status=200) => Response.json(body,{status,headers:cache});
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const string = (value, max) => typeof value === 'string' && value.length <= max;
const id = value => string(value,100) && /^[\w-]+$/.test(value) &&
  !Object.hasOwn(Object.prototype,value) && value !== 'prototype';
const date = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value);
const amount = value => Number.isFinite(value) && value >= 0;
const shifts = ['Morning','Evening','Full day'];

function valid(data){
  if(!object(data) || !Number.isInteger(data.capacity) || data.capacity < 1 ||
    data.capacity > 500 || typeof data.demo !== 'boolean' ||
    !Array.isArray(data.students) || !Array.isArray(data.payments) ||
    !object(data.attendance)) return false;

  const seats = new Set();
  const students = new Set();
  for(const row of data.students){
    if(!object(row) || !id(row.id) || students.has(row.id) ||
      !string(row.name,80) || !row.name.trim() || !string(row.phone,24) ||
      !Number.isInteger(row.seat) || row.seat < 0 || row.seat > data.capacity ||
      !shifts.includes(row.shift) || !amount(row.fee) || !date(row.joined)) return false;
    students.add(row.id);
    if(row.seat){
      const blocks = row.shift === 'Full day' ? shifts.slice(0,2) : [row.shift];
      for(const shift of blocks){
        const seat = row.seat + shift;
        if(seats.has(seat)) return false;
        seats.add(seat);
      }
    }
  }

  const payments = new Set();
  for(const row of data.payments){
    if(!object(row) || !id(row.id) || payments.has(row.id) || !id(row.studentId) ||
      (row.studentName !== undefined && !string(row.studentName,80)) ||
      typeof row.month !== 'string' || !/^\d{4}-\d{2}$/.test(row.month) ||
      !date(row.date) || !amount(row.amount) || row.amount === 0) return false;
    payments.add(row.id);
  }

  return Object.entries(data.attendance).every(([day, entries]) =>
    date(day) && object(entries) && Object.entries(entries).every(([member,present]) =>
      id(member) && typeof present === 'boolean'));
}

async function state(db){
  const row = await db.prepare('SELECT revision, data FROM library_state WHERE id = 1').first();
  return row ? {revision:row.revision,data:JSON.parse(row.data)} : {revision:0,data:null};
}

export default {
  async fetch(request,env){
    const url = new URL(request.url);
    const signedIn = Boolean(request.headers.get('oai-authenticated-user-id'));
    if(url.pathname === '/' && request.method === 'GET'){
      return new Response(signedIn ? html : signInPage,{headers:{...cache,'Content-Type':'text/html; charset=utf-8',
        'X-Content-Type-Options':'nosniff',
        'Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'"}});
    }
    if(url.pathname !== '/api/library') return json({error:'Not found'},404);
    if(!signedIn) return json({error:'Sign in required'},401);
    try{
      if(request.method === 'GET') return json(await state(env.DB));
      if(request.method !== 'PUT') return json({error:'Method not allowed'},405);
      if(request.headers.get('origin') !== url.origin ||
        request.headers.get('content-type') !== 'application/json') return json({error:'Invalid request'},403);
      const body = await request.text();
      if(new TextEncoder().encode(body).length > 1_500_000) return json({error:'Backup exceeds 1.5 MB'},413);
      let update;
      try{update=JSON.parse(body)}catch{return json({error:'Invalid JSON'},422)}
      if(!object(update) || !Number.isSafeInteger(update.revision) || update.revision < 0 ||
        !valid(update.data)) return json({error:'Invalid records'},422);

      const {revision,data} = update;
      const value = JSON.stringify(data);
      const statement = revision === 0
        ? env.DB.prepare('INSERT INTO library_state (id, revision, data) VALUES (1, 1, ?) ON CONFLICT(id) DO NOTHING').bind(value)
        : env.DB.prepare('UPDATE library_state SET revision = revision + 1, data = ? WHERE id = 1 AND revision = ?').bind(value,revision);
      const result = await statement.run();
      if(!result.meta.changes) return json(await state(env.DB),409);
      return json({revision:revision+1,data});
    }catch(error){
      console.error('Library database request failed',error);
      return json({error:'Shared storage unavailable'},503);
    }
  }
};
