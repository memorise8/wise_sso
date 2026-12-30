# Wise SSO 맥미니 임시 운영 절차 (우분투 서버 정전·공사 대비)

우분투 서버(지금 운영)가 정전·공사로 꺼지는 동안 맥미니(Apple Silicon)에서 SSO를 운영하기 위한 절차입니다.
공개 주소 `auth.wiseaccounting.co.kr`는 그대로 두고 Cloudflare 터널이 맥을 가리키게만 바꿉니다.
그래서 FANTRA·스크리닝·택시(vat) 같은 서비스의 로그인 설정은 고칠 것이 없습니다.

## 파일

| 파일 | 어디서 실행 | 하는 일 |
|---|---|---|
| `build-image.sh <commit>` | 맥 | 정확한 커밋으로 arm64 이미지를 빌드합니다. 이미지 이름은 `wiseacct-sso-fastapi:cutover-<짧은 커밋>`입니다 |
| `compose.yml` | 맥 | postgres, redis, sso, sweeper(외부 계정 만료 처리, 10분마다), cloudflared(`tunnel` 프로필)를 띄웁니다 |
| `export-db.sh <새 폴더>` | 우분투 | 역할(비밀번호 해시 포함)과 `auth_db`를 내보냅니다. 행 수와 체크섬도 남깁니다 |
| `import-db.sh <폴더>` | 맥 | **빈** postgres에 역할과 `auth_db`를 원래 소유자·권한 그대로 복원하고, 행 수를 비교합니다 |
| `count-rows.sh` | 양쪽 | 주요 표의 행 수만 출력합니다. 개인정보는 출력하지 않습니다 |

compose의 서비스 이름이 `postgres`, `redis`라서 운영 env의 `DATABASE_URL`·`REDIS_URL`을 **고치지 않아도 됩니다.**
역할을 비밀번호 해시째 옮기므로, 앱 계정 비밀번호를 열어 볼 필요도 없습니다.

## 0. 맥 준비 (한 번)
- Docker 실행 환경은 Colima를 씁니다(무료, SSH만으로 관리). OrbStack은 회사 사용이 유료입니다.
  ```sh
  brew install colima docker docker-compose docker-buildx
  # ~/.docker/config.json 에 "cliPluginsExtraDirs": ["/opt/homebrew/lib/docker/cli-plugins"]
  colima start --arch aarch64 --vm-type vz --cpu 4 --memory 8 --disk 60
  brew services start colima          # 로그인 때 자동 시작
  sudo pmset -a autorestart 1         # 정전 뒤 자동 켜짐 (+ 자동 로그인)
  ```
- 잠자기를 끄고, 정전 뒤 자동으로 켜지게 하고, 자동 업데이트 재부팅을 끕니다.
- **FileVault를 켜 두었다면** 재부팅 뒤 사람이 잠금을 풀어야 서버가 뜹니다. 정전 기간에 원격 재부팅이 필요할 수 있으면 미리 정합니다.
- 저장소를 받습니다(GitHub 또는 GitLab).
  ```sh
  git clone <저장소 주소> ~/sso-mac/wise_sso
  cd ~/sso-mac/wise_sso/fastapi-auth-server/ops/deployment/macos
  ```
- 비밀 폴더를 만듭니다. 이 폴더는 저장소 밖에 둡니다.
  ```sh
  install -d -m 700 ~/sso-mac/secure
  printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 24)" > ~/sso-mac/secure/postgres.env
  chmod 600 ~/sso-mac/secure/postgres.env
  ```

## 1. 이미지 빌드 (맥)
운영과 같은 커밋으로 빌드합니다. 지금 운영은 `76db0ec`입니다. 이번 이전에는 main(PR #31 포함)을 섞지 않습니다.
```sh
./build-image.sh 76db0ec
# → built wiseacct-sso-fastapi:cutover-76db0ec arch=arm64 revision=76db0ec7...
```

## 2. 운영 env 옮기기 (기정님, wiseacct 계정)
- 우분투의 `~wiseacct/sso-deploy/secure/prod-fastapi.env`를 scp로 맥의 `~/sso-mac/secure/prod-fastapi.env`로 복사하고, 권한을 0600으로 둡니다.
- **바꿀 값은 하나뿐입니다:** `TRUSTED_PROXY_IPS=10.231.240.10` (맥 cloudflared 주소)
- 토큰 서명 키와 휴대폰 번호 암호화 키를 포함해, 나머지 값은 절대 바꾸지 않습니다.
- compose는 env 파일을 `format: raw`로 읽습니다. 클라이언트 비밀 해시의 `$`가 변수로 해석되지 않게 하기 위해서이니 지우지 않습니다.
- 채팅이나 문서에 값을 붙이지 않습니다.

## 3. 리허설 (운영 영향 없음)
1. 우분투에서 내보냅니다. 운영은 계속 돌고 있어도 됩니다(읽기만 함).
   ```sh
   cd ~/repo/wise_sso/fastapi-auth-server/ops/deployment/macos
   ./export-db.sh ~/sso-deploy/secure/mac-rehearsal-$(date +%Y%m%d-%H%M)
   ```
2. 그 폴더를 scp로 맥의 `~/sso-mac/secure/` 아래로 복사합니다.
3. 맥에서 가져오고 띄웁니다. 터널은 아직 켜지 않습니다.
   ```sh
   export SSO_MAC_SECRETS=~/sso-mac/secure SSO_IMAGE=wiseacct-sso-fastapi:cutover-76db0ec
   ./import-db.sh ~/sso-mac/secure/mac-rehearsal-…        # "row counts match" 가 나와야 함
   docker compose -f compose.yml up -d --wait postgres redis sso sweeper
   curl -s http://127.0.0.1:4002/readyz
   curl -s http://127.0.0.1:4002/.well-known/openid-configuration | head -c 200   # issuer 가 https://auth.wiseaccounting.co.kr
   docker compose -f compose.yml logs --tail 50 sso sweeper
   ```
4. 리허설이 끝나면 복사본을 지웁니다. 진짜 전환 때는 빈 DB에 다시 가져옵니다.
   ```sh
   docker compose -f compose.yml down -v
   rm -rf ~/sso-mac/secure/mac-rehearsal-*      # 우분투 쪽 폴더도 지움
   ```

## 4. 맥용 Cloudflare 터널 준비
- Cloudflare Zero Trust → Networks → Tunnels에서 **새 터널**을 만들고, 토큰을 `~/sso-mac/secure/tunnel.env`에 `TUNNEL_TOKEN=...`으로 넣습니다(0600).
- 기존 터널에 맥을 커넥터로 추가하지 않습니다. 기존 터널은 우분투 주소(`…:4002`)로 보내도록 되어 있어서, 트래픽이 섞입니다.
- 공개 주소는 전환할 때 붙입니다. 지금 기존 터널에서 SSO로 가는 주소를 모두 적어 둡니다. 최소 `auth.wiseaccounting.co.kr`이고, 옛 주소가 남아 있으면 그것도 포함합니다.

## 5. 전환 (점검 시간 30분)
1. 우분투에서 운영 SSO와 만료 처리 cron을 멈춥니다.
   ```sh
   docker stop wiseacct-sso-fastapi-prod
   crontab -e      # expire_external_accounts 줄을 주석 처리
   ./export-db.sh ~/sso-deploy/secure/mac-move-$(date +%Y%m%d-%H%M)
   ```
2. 폴더를 맥으로 복사합니다.
3. 맥에서 빈 DB에 가져오고, SSO와 터널을 켭니다.
   ```sh
   docker compose -f compose.yml down -v
   ./import-db.sh ~/sso-mac/secure/mac-move-…            # row counts match
   docker compose -f compose.yml --profile tunnel up -d --wait
   ```
4. Cloudflare에서 기존 터널의 SSO 공개 주소를 지우고, 새 터널에 같은 주소를 `http://sso:4001`로 추가합니다. DNS가 새 터널로 바뀝니다.
5. 확인합니다.
   - `https://auth.wiseaccounting.co.kr/readyz`
   - FANTRA, 스크리닝, 택시(vat) 로그인
   - 고객 가입 한 번(이메일 인증번호, 문자 인증)
   - 사용자는 모두 한 번 다시 로그인해야 합니다. Redis를 옮기지 않기 때문입니다.
6. 문자(SENS)나 카카오 로그인이 막히면, 콘솔의 서버 IP 허용 목록에 맥의 바깥 IP를 넣습니다.

## 6. 되돌리기 (정전 전, 전환 직후 문제가 있을 때)
- Cloudflare 공개 주소를 기존 터널로 되돌리고, 우분투에서 `docker start wiseacct-sso-fastapi-prod`를 하고 cron을 되살립니다.
- 맥에서 그사이 생긴 가입이나 변경은 사라집니다. 그래서 전환 직후 30분 안에만 이 방법을 씁니다.

## 7. 공사 뒤 복귀
같은 방법을 반대 방향으로 합니다.
1. 맥에서 `docker compose -f compose.yml stop sso sweeper` 후 내보냅니다. 맥에는 `sha256sum`이 없으면 `shasum`이 쓰입니다.
   ```sh
   SSO_PG_CONTAINER=wise-sso-mac-postgres-1 ./export-db.sh ~/sso-mac/secure/back-$(date +%Y%m%d-%H%M)
   ```
2. 우분투의 기존 `auth_db`는 백업한 뒤 비우고 가져옵니다. 이 단계는 복귀 때 별도 지시서로 드립니다.
3. 맥에서 그대로 운영을 계속할지는 그때 정합니다.
