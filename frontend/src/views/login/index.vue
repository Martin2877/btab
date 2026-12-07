<template>
  <div class="login-shell">
    <div class="login-backdrop" aria-hidden="true"></div>
    <main class="login-panel">
      <section class="brand-panel" aria-label="BTAB">
        <div class="brand-mark">
          <img :src="websiteConfig.loginImage" alt="BTAB logo" />
          <span>{{ $t('login.eyebrow') }}</span>
        </div>
        <h1>{{ $t('login.welcomeTitle') }}</h1>
        <p class="brand-desc">{{ $t('login.welcomeDesc') }}</p>
        <div class="feature-list">
          <div class="feature-item">
            <span class="feature-icon"><n-icon size="22"><ThunderboltOutlined /></n-icon></span>
            <div>
              <strong>{{ $t('login.feature1Title') }}</strong>
              <small>{{ $t('login.feature1Desc') }}</small>
            </div>
          </div>
          <div class="feature-item">
            <span class="feature-icon"><n-icon size="22"><RadarChartOutlined /></n-icon></span>
            <div>
              <strong>{{ $t('login.feature2Title') }}</strong>
              <small>{{ $t('login.feature2Desc') }}</small>
            </div>
          </div>
          <div class="feature-item">
            <span class="feature-icon"><n-icon size="22"><SafetyCertificateOutlined /></n-icon></span>
            <div>
              <strong>{{ $t('login.feature3Title') }}</strong>
              <small>{{ $t('login.feature3Desc') }}</small>
            </div>
          </div>
        </div>
      </section>

      <section class="login-card" aria-labelledby="login-title">
        <div class="signin-heading">
          <span class="signin-kicker">{{ $t('login.localHint') }}</span>
          <h2 id="login-title">{{ $t('login.signInTitle') }}</h2>
          <p>{{ $t('login.signInDesc') }}</p>
        </div>
        <n-form
          ref="formRef"
          label-placement="top"
          size="large"
          :model="formInline"
          :rules="rules"
          @keydown.enter="handleSubmit"
        >
          <n-form-item path="username" :label="$t('login.username')">
            <n-input
              v-model:value="formInline.username"
              :placeholder="$t('请输入用户名')"
              autocomplete="username"
              :input-props="{ autocomplete: 'username' }"
            >
              <template #prefix>
                <n-icon size="18" color="#64748b">
                  <PersonOutline />
                </n-icon>
              </template>
            </n-input>
          </n-form-item>
          <n-form-item path="password" :label="$t('login.password')">
            <n-input
              v-model:value="formInline.password"
              type="password"
              show-password-on="click"
              :placeholder="$t('请输入密码')"
              :input-props="{ autocomplete: 'current-password' }"
            >
              <template #prefix>
                <n-icon size="18" color="#64748b">
                  <LockClosedOutline />
                </n-icon>
              </template>
            </n-input>
          </n-form-item>
          <div class="form-row">
            <n-checkbox v-model:checked="autoLogin">{{ $t('login.autoLogin') }}</n-checkbox>
            <span class="version">{{ $t('login.version') }} {{ appVersion }}</span>
          </div>
          <n-button
            type="primary"
            size="large"
            block
            round
            class="submit-button"
            :loading="loading"
            @click="handleSubmit"
          >
            {{ $t('login.submit') }}
          </n-button>
        </n-form>
      </section>
    </main>
  </div>
</template>

<script lang="ts" setup>
  import { reactive, ref } from 'vue';
  import { useRoute, useRouter } from 'vue-router';
  import { useUserStore } from '@/store/modules/user';
  import { useMessage } from 'naive-ui';
  import { ResultEnum } from '@/enums/httpEnum';
  import { PersonOutline, LockClosedOutline } from '@vicons/ionicons5';
  import {
    RadarChartOutlined,
    SafetyCertificateOutlined,
    ThunderboltOutlined,
  } from '@vicons/antd';
  import { PageEnum } from '@/enums/pageEnum';
  import { websiteConfig } from '@/config/website.config';
  import { t } from '@/locales';
  import { version as appVersion } from '../../../package.json';

  interface FormState {
    username: string;
    password: string;
  }

  const formRef = ref();
  const message = useMessage();
  const loading = ref(false);
  const autoLogin = ref(true);
  const LOGIN_NAME = PageEnum.BASE_LOGIN_NAME;

  const formInline = reactive({
    username: 'admin',
    password: '123456',
    isCaptcha: true,
  });

  const rules = {
    username: { required: true, message: t('请输入用户名'), trigger: 'blur' },
    password: { required: true, message: t('请输入密码'), trigger: 'blur' },
  };

  const userStore = useUserStore();
  const router = useRouter();
  const route = useRoute();

  const handleSubmit = (e) => {
    e.preventDefault();
    formRef.value.validate(async (errors) => {
      if (!errors) {
        const { username, password } = formInline;
        message.loading(t('登录中...'));
        loading.value = true;

        const params: FormState = {
          username,
          password,
        };

        try {
          const { code, message: msg } = await userStore.login(params);
          message.destroyAll();
          if (code == ResultEnum.SUCCESS) {
            const toPath = decodeURIComponent((route.query?.redirect || '/') as string);
            message.success(t('登录成功，即将进入系统'));
            if (route.name === LOGIN_NAME) {
              router.replace('/');
            } else router.replace(toPath);
          } else {
            message.info(msg || t('登录失败'));
          }
        } finally {
          loading.value = false;
        }
      } else {
        message.error(t('请填写完整信息，并且进行验证码校验'));
      }
    });
  };
</script>

<style lang="less" scoped>
  .login-shell {
    position: relative;
    min-height: 100vh;
    overflow: hidden;
    color: #0f172a;
    background:
      radial-gradient(circle at 12% 18%, rgba(34, 211, 238, 0.18), transparent 28%),
      radial-gradient(circle at 86% 8%, rgba(37, 99, 235, 0.22), transparent 32%),
      linear-gradient(135deg, #071426 0%, #0b1f3a 44%, #eef5ff 44.2%, #f8fbff 100%);
  }

  .login-backdrop {
    position: absolute;
    inset: 0;
    pointer-events: none;
    opacity: 0.55;
    background-image:
      linear-gradient(rgba(148, 163, 184, 0.09) 1px, transparent 1px),
      linear-gradient(90deg, rgba(148, 163, 184, 0.09) 1px, transparent 1px);
    background-size: 44px 44px;
    mask-image: linear-gradient(90deg, #000 0%, transparent 66%);
  }

  .login-panel {
    position: relative;
    z-index: 1;
    display: grid;
    grid-template-columns: minmax(420px, 1.05fr) minmax(380px, 520px);
    gap: clamp(28px, 5vw, 82px);
    align-items: center;
    width: min(1160px, calc(100% - 48px));
    min-height: 100vh;
    margin: 0 auto;
    padding: 48px 0;
  }

  .brand-panel {
    color: #e2e8f0;
    padding: 24px 0;

    h1 {
      max-width: 660px;
      margin: 28px 0 16px;
      color: #ffffff;
      font-size: clamp(32px, 4.3vw, 54px);
      line-height: 1.08;
      letter-spacing: -0.04em;
    }
  }

  .brand-mark {
    display: inline-flex;
    align-items: center;
    gap: 12px;
    padding: 8px 12px;
    border: 1px solid rgba(148, 163, 184, 0.22);
    border-radius: 999px;
    background: rgba(15, 23, 42, 0.42);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08);
    color: #bae6fd;
    font-size: 13px;
    font-weight: 650;
    letter-spacing: 0.04em;

    img {
      width: 30px;
      height: 30px;
      object-fit: contain;
    }
  }

  .brand-desc {
    max-width: 580px;
    margin: 0;
    color: #aebdd2;
    font-size: 16px;
    line-height: 1.8;
  }

  .feature-list {
    display: grid;
    gap: 14px;
    max-width: 610px;
    margin-top: 42px;
  }

  .feature-item {
    display: flex;
    gap: 14px;
    align-items: flex-start;
    padding: 16px 18px;
    border: 1px solid rgba(148, 163, 184, 0.16);
    border-radius: 16px;
    background: rgba(15, 23, 42, 0.42);
    box-shadow: 0 16px 34px rgba(2, 6, 23, 0.14);
    backdrop-filter: blur(12px);

    strong {
      display: block;
      margin-bottom: 4px;
      color: #f8fafc;
      font-size: 15px;
    }

    small {
      display: block;
      color: #9fb0c8;
      font-size: 13px;
      line-height: 1.55;
    }
  }

  .feature-icon {
    display: inline-flex;
    flex: 0 0 42px;
    align-items: center;
    justify-content: center;
    width: 42px;
    height: 42px;
    border-radius: 12px;
    color: #67e8f9;
    background: linear-gradient(135deg, rgba(8, 145, 178, 0.22), rgba(37, 99, 235, 0.2));
  }

  .login-card {
    padding: clamp(26px, 4vw, 42px);
    border: 1px solid rgba(226, 232, 240, 0.86);
    border-radius: 24px;
    background: rgba(255, 255, 255, 0.9);
    box-shadow: 0 24px 80px rgba(15, 23, 42, 0.18);
    backdrop-filter: blur(18px);
  }

  .signin-heading {
    margin-bottom: 26px;

    h2 {
      margin: 8px 0 8px;
      color: #0f172a;
      font-size: 28px;
      line-height: 1.2;
      letter-spacing: -0.03em;
    }

    p {
      margin: 0;
      color: #64748b;
      line-height: 1.6;
    }
  }

  .signin-kicker {
    display: inline-flex;
    padding: 5px 10px;
    border-radius: 999px;
    color: #1d4ed8;
    background: #dbeafe;
    font-size: 12px;
    font-weight: 700;
  }

  .form-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin: -4px 0 18px;
    color: #64748b;
  }

  .version {
    font-family: 'JetBrains Mono', 'Fira Code', Consolas, monospace;
    font-size: 12px;
  }

  .submit-button {
    height: 46px;
    font-size: 15px;
    font-weight: 700;
    box-shadow: 0 12px 24px rgba(37, 99, 235, 0.22);
  }

  :deep(.n-form-item-label) {
    color: #334155;
    font-weight: 650;
  }

  :deep(.n-input) {
    min-height: 44px;
  }

  @media (max-width: 920px) {
    .login-shell {
      overflow-y: auto;
      background:
        radial-gradient(circle at 12% 0%, rgba(34, 211, 238, 0.2), transparent 34%),
        linear-gradient(180deg, #071426 0%, #0b1f3a 46%, #f8fbff 46.2%, #f8fbff 100%);
    }

    .login-panel {
      grid-template-columns: 1fr;
      gap: 22px;
      width: min(560px, calc(100% - 28px));
      padding: 28px 0;
    }

    .brand-panel {
      padding-bottom: 0;

      h1 {
        margin: 20px 0 10px;
        font-size: clamp(28px, 8vw, 40px);
      }
    }

    .feature-list {
      grid-template-columns: 1fr;
      margin-top: 22px;
    }

    .feature-item {
      padding: 12px 14px;
    }
  }

  @media (max-width: 560px) {
    .login-panel {
      width: min(100% - 20px, 520px);
    }

    .brand-desc {
      font-size: 14px;
    }

    .feature-list {
      display: none;
    }

    .login-card {
      padding: 24px 18px;
      border-radius: 18px;
    }

    .form-row {
      align-items: flex-start;
      flex-direction: column;
      margin-top: 0;
    }
  }
</style>
